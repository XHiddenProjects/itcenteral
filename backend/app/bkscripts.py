"""Scripts that perform backups and restores. The same generator serves this server (run locally) and every managed computer
(run by its agent), so a plan behaves identically wherever it runs.

Backup types, as in Windows Server Backup:
  full     the entire machine: every volume plus system state, enough to rebuild it bare-metal
  volumes  chosen volumes / mount points
  files    chosen files and folders

Windows: `wbadmin` images (full, volumes; it uses VSS and keeps its own versions; the target is a drive letter or a network share)
and, for files, a Volume Shadow Copy snapshot read with tar.exe so open files are consistent.
Linux / macOS: tar archives (ownership, permissions, ACLs and extended attributes preserved) of the chosen filesystems, plus a
text file with the partition table, mounts and package list needed to rebuild.
Where the archive goes: a folder / drive / share on the machine (`local`, `share`) or streamed to the ITCenteral server (`server`).
Scripts print `ITC-RESULT size=<bytes> name=<file>` for each artefact so the caller can record it.
"""
import re
import shlex

from .errors import UserError

TYPES = ("full", "volumes", "files")
WIN_DRIVE = re.compile(r"^[A-Za-z]:\\?$")
_BAD_WIN = frozenset('*?"<>|')


def _win_clean(p: str) -> bool:
    return not any(c in _BAD_WIN or ord(c) < 32 for c in p)


def _unc_parts(p: str) -> list[str] | None:
    """['host', 'share', ...] for \\\\host\\share[\\sub], else None (plain splitting, no backtracking patterns)."""
    if not p.startswith("\\\\"):
        return None
    parts = p[2:].split("\\")
    return parts if len(parts) >= 2 and parts[0] and parts[1] and ":" not in parts[0] + parts[1] and "/" not in parts[0] + parts[1] else None


def is_win_share(p: str) -> bool:
    return len(p) < 1000 and _win_clean(p) and _unc_parts(p) is not None


def is_win_path(p: str) -> bool:
    if len(p) >= 1000 or not _win_clean(p):
        return False
    if len(p) >= 3 and p[0].isalpha() and p[0].isascii() and p[1:3] == ":\\":
        return ":" not in p[2:]
    return _unc_parts(p) is not None


UNIX_PATH = re.compile(r"^/[^\x00-\x1f]*$")


def psq(s: str) -> str:
    """A PowerShell single-quoted literal."""
    return "'" + str(s).replace("'", "''") + "'"


def valid_win_target(t: str) -> bool:
    """wbadmin writes to a volume (E:) or a network share (\\\\nas\\backups); not to a plain folder."""
    return bool(WIN_DRIVE.match(t) or is_win_share(t))


def check_path(os_family: str, p: str, what: str = "path") -> str:
    p = (p or "").strip()
    if ".." in re.split(r"[\\/]", p):
        raise UserError(f"The {what} must not contain '..'")
    ok = is_win_path(p) if os_family == "windows" else UNIX_PATH.match(p)
    if not ok:
        raise UserError(f"Use a full {what} such as " + (r"D:\Backups or \\nas\backups" if os_family == "windows" else "/mnt/backup"))
    return p


def validate(os_family: str, typ: str, items: list[str], dest_kind: str, dest: str) -> tuple[list[str], str]:
    """Check a plan against what the operating system can do; returns the cleaned (items, dest)."""
    if typ not in TYPES:
        raise UserError("Choose a full server, volume or files backup")
    if dest_kind not in ("local", "share", "server"):
        raise UserError("Choose where the backup goes")
    win = os_family == "windows"
    items = [i.strip() for i in items if i and i.strip()]
    if typ in ("volumes", "files") and not items:
        raise UserError("Choose at least one volume" if typ == "volumes" else "Choose at least one file or folder")
    if typ == "volumes":
        clean = []
        for i in items:
            if win:
                if not WIN_DRIVE.match(i):
                    raise UserError("Volumes look like C: or D:")
                clean.append(i[:2].upper())
            else:
                clean.append(check_path(os_family, i, "mount point"))
        items = clean
    elif typ == "files":
        items = [check_path(os_family, i, "path") for i in items]
    else:
        items = []
    if dest_kind == "server":
        if win and typ != "files":
            raise UserError("Windows images are written by Windows Server Backup to a drive or a network share. They cannot be sent to this server; choose a drive or share")
        return items, ""
    dest = (dest or "").strip()
    if win and typ in ("full", "volumes"):
        if not valid_win_target(dest):
            raise UserError("Windows Server Backup needs a drive such as E: or a network share such as \\\\nas\\backups")
        dest = dest[:2].upper() if WIN_DRIVE.match(dest) else dest.rstrip("\\")
    else:
        dest = check_path(os_family, dest, "destination folder")
    return items, dest


# --------------------------------------------------------------------------- Windows
_PS_PIN = r'''Add-Type -TypeDefinition @"
using System; using System.Net; using System.Net.Security; using System.Security.Cryptography; using System.Security.Cryptography.X509Certificates;
public static class ItcPinJob { public static string Pin = "";
  public static bool Check(object s, X509Certificate c, X509Chain ch, SslPolicyErrors e) { if (Pin.Length == 0) return e == SslPolicyErrors.None;
    using (var h = SHA256.Create()) { return BitConverter.ToString(h.ComputeHash(c.GetRawCertData())).Replace("-", "").ToLower() == Pin; } }
  public static void On(string p) { Pin = (p ?? "").ToLower(); ServicePointManager.ServerCertificateValidationCallback = new RemoteCertificateValidationCallback(Check); } }
"@ -ErrorAction SilentlyContinue
[ItcPinJob]::On($env:ITC_PIN); [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
'''

_PS_UPLOAD = _PS_PIN + r'''
function Send-ItcFile([string]$Path, [string]$Name) {
  $req = [Net.HttpWebRequest]::Create("$($env:ITC_SERVER)/api/agent/upload/$($env:ITC_JOB)/$Name")
  $req.Method = 'PUT'; $req.Headers.Add('Authorization', "Bearer $($env:ITC_TOKEN)"); $req.AllowWriteStreamBuffering = $false; $req.SendChunked = $true
  $req.Timeout = 86400000; $req.ReadWriteTimeout = 3600000
  $fs = [IO.File]::OpenRead($Path)
  try { $rs = $req.GetRequestStream(); try { $fs.CopyTo($rs, 1048576) } finally { $rs.Close() } } finally { $fs.Close() }
  $resp = $req.GetResponse(); $resp.Close()
}
'''


def windows_backup(typ: str, items: list[str], dest_kind: str, dest: str, keep_last: int, keep_days: int) -> str:
    head = f"""$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$stem = 'itcenteral-backup-' + (Get-Date -Format 'yyyyMMdd-HHmmss')
$dest = {psq(dest)}
$keep = {int(keep_last)}
$keepDays = {int(keep_days)}
$items = @({', '.join(psq(i) for i in items)})
"""
    if typ in ("full", "volumes"):
        body = r"""if (-not (Get-Command wbadmin.exe -ErrorAction SilentlyContinue)) {
  throw 'Windows Server Backup (wbadmin) is not installed. On Windows Server run: Install-WindowsFeature Windows-Server-Backup. Windows client editions without wbadmin can only use the Individual files and folders type.'
}
"""
        if typ == "full":
            body += r"""$vols = @(Get-Volume | Where-Object { $_.DriveType -eq 'Fixed' -and $_.DriveLetter } | ForEach-Object { "$($_.DriveLetter):" })
if ($dest.Length -le 3) { $vols = @($vols | Where-Object { $_ -ne $dest.Substring(0, 2).ToUpper() }) }
$flags = @('-allCritical', '-systemState')
"""
        else:
            body += "$vols = @($items)\n$flags = @()\n"
        body += r"""if (-not $vols) { throw 'No volumes to back up.' }
Write-Output ("Backing up " + ($vols -join ', ') + " to $dest with Windows Server Backup (VSS)")
$ErrorActionPreference = 'Continue'   # wbadmin writes progress to stderr; that must not abort the script (Stop would turn it into an error)
$lines = New-Object System.Collections.Generic.List[string]
& wbadmin.exe start backup "-backupTarget:$dest" ("-include:" + ($vols -join ',')) @flags -vssFull -quiet 2>&1 | ForEach-Object { $t = "$_"; $lines.Add($t); $t }
$rc = $LASTEXITCODE
$ErrorActionPreference = 'Stop'
$said = ($lines -join "`n")
$okText = $said -match '(?i)(completed successfully|successfully completed|backup completed)'
$badText = $said -match '(?i)(backup operation .{0,40}(failed|stopped)|the backup failed|error code|access is denied|cannot find)'
if (($rc -ne 0 -and -not $okText) -or ($rc -ne 0 -and $badText -and -not $okText)) { throw "wbadmin failed with exit code $rc. See the output above." }
if ($rc -ne 0) { Write-Output "wbadmin returned exit code $rc but reported that the backup completed; counting it as done." }
if ($dest.Length -le 3 -and $keep -gt 0) {   # drives keep versions; a problem trimming old ones never fails a finished backup
  try { $ErrorActionPreference = 'Continue'; & wbadmin.exe delete backup "-backupTarget:$dest" "-keepVersions:$keep" -quiet 2>&1 | ForEach-Object { "$_" } } catch { Write-Output "Could not remove old versions: $_" }
  $ErrorActionPreference = 'Stop'
}
Write-Output "ITC-RESULT size=0 name=$stem (Windows Server Backup image on $dest)"
exit 0
"""
        return head + body
    # individual files and folders: read from a Volume Shadow Copy so open files are consistent
    body = r"""if (-not (Get-Command tar.exe -ErrorAction SilentlyContinue)) { throw 'tar.exe is missing (Windows 10 1803 / Server 2019 or later is needed for file backups).' }
""" + (_PS_UPLOAD if dest_kind == "server" else "") + r"""$out = if ($dest) { $dest } else { Join-Path $env:TEMP 'itcenteral-backup' }
New-Item -ItemType Directory -Force -Path $out | Out-Null
$byVol = $items | Group-Object { $_.Substring(0, 3).ToUpper() }
foreach ($g in $byVol) {
  $root = $g.Name
  $isDrive = $root -match '^[A-Z]:\\$'
  $letter = if ($isDrive) { $root.Substring(0, 1) } else { 'net' }
  $link = $null; $sc = $null
  if ($isDrive) {
    try {
      $r = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{ Volume = $root; Context = 'ClientAccessible' }
      if ($r.ReturnValue -eq 0) {
        $sc = Get-CimInstance Win32_ShadowCopy | Where-Object { $_.ID -eq $r.ShadowID }
        $link = Join-Path $env:ProgramData ("ITCenteral\vss-" + $letter)
        New-Item -ItemType Directory -Force -Path (Split-Path $link) | Out-Null
        if (Test-Path $link) { cmd.exe /c rmdir "$link" | Out-Null }
        cmd.exe /c mklink /d "$link" ($sc.DeviceObject + '\') | Out-Null
        Write-Output "Snapshot of $root created (VSS)"
      } else { Write-Output "VSS snapshot of $root failed (code $($r.ReturnValue)); files that are open may be skipped" }
    } catch { Write-Output ("VSS is not available for ${root}: " + $_.Exception.Message + ". Files that are open may be skipped.") }
  }
  try {
    $file = Join-Path $out ("$stem-" + $letter + '.tar.gz')
    $rel = @($g.Group | ForEach-Object { $_.Substring($root.Length).TrimStart('\') })
    $from = if ($link -and (Test-Path $link)) { $link } else { $root }
    $tmpList = Join-Path $env:TEMP ('itc-list-' + [guid]::NewGuid().ToString('N') + '.txt')
    [IO.File]::WriteAllLines($tmpList, [string[]]$(if ($rel -contains '') { '.' } else { $rel }))
    & tar.exe -czf $file -C $from -T $tmpList 2>&1 | ForEach-Object { $_ }
    $trc = $LASTEXITCODE
    Remove-Item $tmpList -Force -ErrorAction SilentlyContinue
    if ($trc -gt 1) { throw "tar failed with exit code $trc" }
    $size = (Get-Item $file).Length
    $leaf = Split-Path $file -Leaf
""" + ("""    Send-ItcFile $file $leaf
    Remove-Item $file -Force
""" if dest_kind == "server" else "") + r"""    Write-Output "ITC-RESULT size=$size name=$leaf"
  } finally {
    if ($link) { cmd.exe /c rmdir "$link" | Out-Null }
    if ($sc) { $sc | Remove-CimInstance -ErrorAction SilentlyContinue }
  }
}
"""
    if dest_kind != "server":
        body += r"""$i = 0
foreach ($f in @(Get-ChildItem $out -Filter 'itcenteral-backup-*.tar.gz' | Sort-Object Name -Descending)) {
  $i++
  if ($i -le $keep) { continue }
  if ($keepDays -gt 0 -and $f.LastWriteTime -gt (Get-Date).AddDays(-$keepDays)) { continue }
  Remove-Item -LiteralPath $f.FullName -Force
  Write-Output ("Removed old backup " + $f.Name)
}
"""
    return head + body


# --------------------------------------------------------------------------- Linux / macOS
def unix_backup(typ: str, items: list[str], dest_kind: str, dest: str, keep_last: int, keep_days: int) -> str:
    paths = " ".join(shlex.quote(i) for i in items)
    return f"""#!/bin/bash
# ITCenteral backup: {typ}
TYPE={shlex.quote(typ)}
DEST={shlex.quote(dest)}
UPLOAD={1 if dest_kind == 'server' else 0}
KEEP={int(keep_last)}
DAYS={int(keep_days)}
ITEMS=({paths})
""" + r'''STEM="itcenteral-backup-$(date +%Y%m%d-%H%M%S)"
OSN=$(uname -s)
if [ "$(id -u)" != 0 ] && [ "$TYPE" != files ]; then echo "Backups of whole volumes need root (the agent runs as root)." >&2; exit 3; fi
PIN=""; [ -n "$ITC_PIN" ] && PIN="-k --pinnedpubkey sha256//$ITC_PIN"
TARX=""
if [ "$OSN" = Linux ] && tar --help 2>&1 | grep -q -- --xattrs; then
  TARX="--xattrs --acls --numeric-owner"; tar --help 2>&1 | grep -q -- --selinux && TARX="$TARX --selinux"
fi
if [ "$UPLOAD" = 0 ]; then mkdir -p "$DEST" || exit 4; fi

local_mounts() {
  if [ "$OSN" = Darwin ]; then echo /; [ -d /System/Volumes/Data ] && echo /System/Volumes/Data; return; fi
  awk '$3 ~ /^(ext2|ext3|ext4|xfs|btrfs|zfs|f2fs|vfat|exfat|ntfs|ntfs3|jfs|reiserfs|fuseblk|apfs|hfs)$/ {print $2}' /proc/self/mounts | sed 's/\\040/ /g' | sort -u
}

info_file() {
  {
    echo "== ITCenteral backup $STEM ($TYPE) =="; date -u; uname -a
    echo "== block devices =="; lsblk -f 2>/dev/null || diskutil list 2>/dev/null
    echo "== partition tables =="
    for d in $(lsblk -dno NAME,TYPE 2>/dev/null | awk '$2=="disk"{print $1}'); do echo "-- /dev/$d"; sfdisk -d "/dev/$d" 2>/dev/null; done
    echo "== mounts =="; mount
    echo "== fstab =="; cat /etc/fstab 2>/dev/null
    echo "== packages =="; (dpkg-query -W 2>/dev/null || rpm -qa 2>/dev/null || apk info -v 2>/dev/null || brew list --versions 2>/dev/null) | head -5000
  } 2>/dev/null
}

if [ "$TYPE" = full ]; then SRC=$(local_mounts); else SRC=$(printf '%s\n' "${ITEMS[@]}"); fi
[ -n "$SRC" ] || { echo "Nothing to back up." >&2; exit 5; }

# folders that are never worth archiving, relative to the archived root
ROOT_EXC=(proc sys dev run tmp var/tmp var/run var/lib/docker var/lib/containers snap lost+found private/var/vm private/tmp Volumes .Spotlight-V100 .fseventsd)

n=0; total=0
while IFS= read -r p; do
  [ -z "$p" ] && continue
  n=$((n+1))
  tag=$(printf '%s' "$p" | sed 's#^/*##; s#[^A-Za-z0-9._-]#_#g'); [ -z "$tag" ] && tag=root; tag=${tag: -40}
  EXCL=(); ONEFS=""
  if [ "$TYPE" = files ]; then
    set -- -C "$(dirname "$p")" "$(basename "$p")"
  else
    ONEFS="--one-file-system"
    set -- -C "$p" .
    if [ "$p" = / ]; then for x in "${ROOT_EXC[@]}"; do EXCL+=("--exclude=./$x"); done; fi
    if [ "$UPLOAD" = 0 ]; then
      case "$DEST/" in "${p%/}/"*) rel="${DEST#${p%/}}"; EXCL+=("--exclude=.${rel%/}");; esac
    fi
  fi
  NAME="$STEM-$tag.tar.gz"
  rcf=$(mktemp)
  echo "Archiving $p ..."
  if [ "$UPLOAD" = 1 ]; then
    ( tar -cp $ONEFS $TARX "${EXCL[@]}" -f - "$@" 2>"$rcf.err"; echo $? > "$rcf" ) | gzip -1 | curl -sS --fail -m 0 -X PUT -H "Authorization: Bearer $ITC_TOKEN" $PIN -T - "$ITC_SERVER/api/agent/upload/$ITC_JOB/$NAME" > /dev/null
    up=$?
    size=0
  else
    ( tar -cp $ONEFS $TARX "${EXCL[@]}" -f - "$@" 2>"$rcf.err"; echo $? > "$rcf" ) | gzip -1 > "$DEST/$NAME.part"
    up=$?
    if [ $up -eq 0 ]; then mv "$DEST/$NAME.part" "$DEST/$NAME"; size=$(wc -c < "$DEST/$NAME" | tr -d ' '); fi
  fi
  trc=$(cat "$rcf" 2>/dev/null || echo 2)
  head -c 2000 "$rcf.err" 2>/dev/null >&2
  rm -f "$rcf" "$rcf.err"
  if [ $up -ne 0 ]; then echo "Writing or uploading the archive failed" >&2; exit 6; fi
  if [ "$trc" -gt 1 ]; then echo "tar failed with exit code $trc" >&2; exit 7; fi
  total=$((total + size))
  echo "ITC-RESULT size=$size name=$NAME"
done <<EOF
$SRC
EOF

if [ "$UPLOAD" = 0 ]; then
  info_file > "$DEST/$STEM.info.txt"
  i=0
  ls -1 "$DEST" | grep '^itcenteral-backup-[0-9]*-[0-9]*-.*\.tar\.gz$' | sed 's/^\(itcenteral-backup-[0-9]*-[0-9]*\)-.*/\1/' | sort -ru | while IFS= read -r s; do
    i=$((i+1))
    [ "$i" -le "$KEEP" ] && continue
    if [ "$DAYS" -gt 0 ] && [ -n "$(find "$DEST" -maxdepth 1 -name "$s-*" -mtime -"$DAYS" 2>/dev/null | head -n 1)" ]; then continue; fi
    find "$DEST" -maxdepth 1 \( -name "$s-*.tar.gz" -o -name "$s.info.txt" \) -type f -delete
    echo "Removed old backup $s"
  done
fi
echo "Done: $n archive(s), $total bytes"
'''


def backup_script(os_family: str, typ: str, items: list[str], dest_kind: str, dest: str, keep_last: int, keep_days: int) -> str:
    if os_family == "windows":
        return windows_backup(typ, items, dest_kind, dest, keep_last, keep_days)
    return unix_backup(typ, items, dest_kind, dest, keep_last, keep_days)


# --------------------------------------------------------------------------- restore
def restore_script(os_family: str, source: str, name_or_path: str, target: str) -> str:
    """source: 'server' (the agent downloads the archive from this server) or 'path' (an archive on the machine itself)."""
    if os_family == "windows":
        if source == "server":
            get = _PS_PIN + f"""$f = Join-Path $env:TEMP 'itc-restore.tar.gz'
$wc = New-Object Net.WebClient; $wc.Headers.Add('Authorization', "Bearer $($env:ITC_TOKEN)")
$wc.DownloadFile("$($env:ITC_SERVER)/api/agent/download/$($env:ITC_JOB)/{name_or_path}", $f)
"""
        else:
            get = f"$f = {psq(name_or_path)}\n"
        return f"""$ErrorActionPreference = 'Stop'
{get}New-Item -ItemType Directory -Force -Path {psq(target)} | Out-Null
& tar.exe -xzf $f -C {psq(target)} 2>&1 | ForEach-Object {{ $_ }}
if ($LASTEXITCODE -ne 0) {{ throw "tar failed with exit code $LASTEXITCODE" }}
{"Remove-Item $f -Force" if source == "server" else ""}
'Restored into ' + {psq(target)}
"""
    q = shlex.quote
    if source == "server":
        fetch = ('PIN=""; [ -n "$ITC_PIN" ] && PIN="-k --pinnedpubkey sha256//$ITC_PIN"\n'
                 f'curl -sS --fail -m 0 $PIN -H "Authorization: Bearer $ITC_TOKEN" "$ITC_SERVER/api/agent/download/$ITC_JOB/{name_or_path}"')
    else:
        fetch = f"cat {q(name_or_path)}"
    return f"""#!/bin/bash
set -o pipefail
mkdir -p {q(target)} || exit 4
{fetch} | tar -xpzf - -C {q(target)} --numeric-owner 2>&1
rc=$?
[ $rc -eq 0 ] && echo "Restored into "{q(target)}
exit $rc
"""
