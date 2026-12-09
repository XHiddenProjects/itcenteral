"""Server management + endpoint management actions.

Every action is a fixed command template per OS. User-supplied parameters are validated against strict
patterns and quoted, so nothing is ever concatenated into a shell as raw text. The only free-form
execution path is `run_script`, which is admin-only and always audit-logged.
"""
import re
import shlex

from . import compliance, connectors
from .errors import UserError

NAME_RE = re.compile(r"^[A-Za-z0-9_.@\-: ]{1,128}$")


def _name(v: str) -> str:
    if not v or not NAME_RE.match(v):
        raise UserError("Invalid name")
    return v


def _ps_q(v: str) -> str:
    return "'" + v.replace("'", "''") + "'"


def _int(v, lo, hi, default):
    try:
        n = int(v)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, n))


# action id -> dict(title, role, os -> builder(params)->command, params, danger)
ACTIONS: dict[str, dict] = {
    "services": {"root": False, "title": "List services", "role": "viewer", "params": [],
                 "windows": lambda p: "Get-Service | Sort-Object Status,Name | Select Name,DisplayName,Status,StartType | Format-Table -Auto | Out-String -Width 200",
                 "linux": lambda p: "systemctl list-units --type=service --all --no-pager --plain | head -300",
                 "macos": lambda p: "launchctl list | head -300"},
    "processes": {"root": False, "title": "Top processes", "role": "viewer", "params": [],
                  "windows": lambda p: "Get-Process | Sort-Object CPU -Desc | Select -First 30 Name,Id,CPU,@{n='MB';e={[int]($_.WS/1MB)}} | Format-Table -Auto | Out-String",
                  "linux": lambda p: "ps aux --sort=-%cpu | head -31",
                  "macos": lambda p: "ps aux -r | head -31"},
    "disk": {"root": False, "title": "Disk usage", "role": "viewer", "params": [],
             "windows": lambda p: "Get-PSDrive -PSProvider FileSystem | Select Name,@{n='UsedGB';e={[math]::Round($_.Used/1GB,1)}},@{n='FreeGB';e={[math]::Round($_.Free/1GB,1)}} | Format-Table -Auto | Out-String",
             "linux": lambda p: "df -hT -x tmpfs -x devtmpfs",
             "macos": lambda p: "df -h"},
    "logs": {"title": "Recent system log", "role": "technician", "params": [{"name": "lines", "default": 100}],
             "windows": lambda p: f"Get-WinEvent -LogName System -MaxEvents {_int(p.get('lines'), 10, 500, 100)} | Select TimeCreated,LevelDisplayName,ProviderName,@{{n='Msg';e={{($_.Message -split \"`n\")[0]}}}} | Format-Table -Wrap -Auto | Out-String -Width 220",
             "linux": lambda p: f"journalctl -n {_int(p.get('lines'), 10, 500, 100)} --no-pager 2>/dev/null || tail -n {_int(p.get('lines'), 10, 500, 100)} /var/log/syslog",
             "macos": lambda p: f"log show --last 15m --style compact 2>/dev/null | tail -n {_int(p.get('lines'), 10, 500, 100)}"},
    "service_restart": {"title": "Restart service", "role": "technician", "params": [{"name": "name", "required": True}],
                        "windows": lambda p: f"Restart-Service -Name {_ps_q(_name(p['name']))} -Force; Get-Service -Name {_ps_q(p['name'])} | Out-String",
                        "linux": lambda p: f"systemctl restart {shlex.quote(_name(p['name']))} && systemctl status {shlex.quote(p['name'])} --no-pager | head -15",
                        "macos": lambda p: f"launchctl kickstart -k system/{shlex.quote(_name(p['name']))}"},
    "service_stop": {"title": "Stop service", "role": "technician", "params": [{"name": "name", "required": True}], "danger": True,
                     "windows": lambda p: f"Stop-Service -Name {_ps_q(_name(p['name']))} -Force; Get-Service -Name {_ps_q(p['name'])} | Out-String",
                     "linux": lambda p: f"systemctl stop {shlex.quote(_name(p['name']))}; systemctl is-active {shlex.quote(p['name'])}",
                     "macos": lambda p: f"launchctl bootout system/{shlex.quote(_name(p['name']))}"},
    "service_start": {"title": "Start service", "role": "technician", "params": [{"name": "name", "required": True}],
                      "windows": lambda p: f"Start-Service -Name {_ps_q(_name(p['name']))}; Get-Service -Name {_ps_q(p['name'])} | Out-String",
                      "linux": lambda p: f"systemctl start {shlex.quote(_name(p['name']))}; systemctl is-active {shlex.quote(p['name'])}",
                      "macos": lambda p: f"launchctl kickstart system/{shlex.quote(_name(p['name']))}"},
    "kill_process": {"title": "Kill process by PID", "role": "technician", "params": [{"name": "pid", "required": True}], "danger": True,
                     "windows": lambda p: f"Stop-Process -Id {_int(p.get('pid'), 2, 4194304, 0)} -Force",
                     "linux": lambda p: f"kill -TERM {_int(p.get('pid'), 2, 4194304, 0)}",
                     "macos": lambda p: f"kill -TERM {_int(p.get('pid'), 2, 4194304, 0)}"},
    "install_updates": {"title": "Install OS updates", "role": "admin", "params": [], "danger": True, "timeout": 1800,
                        # The Windows Update Agent COM API refuses to download/install from a remote (WinRM/SSH) session with
                        # E_ACCESSDENIED, whatever the account. Microsoft's supported route is to run it locally, so the
                        # work runs in a one-shot scheduled task as SYSTEM and this session just waits for it and prints its log.
                        "windows": lambda p: r"""$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'
$dir=Join-Path $env:ProgramData 'ITCenteral'; New-Item -Force -ItemType Directory $dir | Out-Null
$log=Join-Path $dir 'wu.log'; $done=Join-Path $dir 'wu.done'; $ps1=Join-Path $dir 'wu.ps1'; $name='ITCenteral-InstallUpdates'
Remove-Item $log,$done -ErrorAction SilentlyContinue
@'
$ProgressPreference='SilentlyContinue'
$dir=Join-Path $env:ProgramData 'ITCenteral'; $log=Join-Path $dir 'wu.log'
try {
  $s=New-Object -ComObject Microsoft.Update.Session
  # the update service sometimes times out on the first contact (0x80072EE2 / 0x80072EE7 / 0x80072EFD): reset its proxy settings, restart it and retry
  $r=$null
  for($try=1;$try -le 3 -and -not $r;$try++){
    try { $se=$s.CreateUpdateSearcher(); $r=$se.Search("IsInstalled=0 and IsHidden=0 and Type='Software'") }
    catch {
      if($try -eq 3){ throw }
      "Search attempt $try failed ($($_.Exception.Message)); retrying" | Out-File $log -Append -Encoding utf8
      try { netsh winhttp import proxy source=ie | Out-Null } catch {}
      Restart-Service -Name wuauserv,bits -Force -ErrorAction SilentlyContinue
      Start-Sleep -Seconds (15*$try)
    }
  }
  if($r.Updates.Count -eq 0){ 'No updates pending' | Out-File $log -Encoding utf8 }
  else {
    $c=New-Object -ComObject Microsoft.Update.UpdateColl
    $r.Updates | ForEach-Object { if(-not $_.InstallationBehavior.CanRequestUserInput){[void]$c.Add($_)} }
    $d=$s.CreateUpdateDownloader(); $d.Updates=$c; [void]$d.Download()
    $i=$s.CreateUpdateInstaller(); $i.Updates=$c; $res=$i.Install()
    $codes=@{0='NotStarted';1='InProgress';2='Succeeded';3='SucceededWithErrors';4='Failed';5='Aborted'}
    "Installed $($c.Count) update(s). Result=$($codes[[int]$res.ResultCode]) RebootRequired=$($res.RebootRequired)" | Out-File $log -Encoding utf8
    for($n=0;$n -lt $c.Count;$n++){ "  - $($c.Item($n).Title)" | Out-File $log -Append -Encoding utf8 }
  }
} catch {
  $m=$_.Exception.Message; $wsus=''
  try { $wsus=(Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -ErrorAction Stop).WUServer } catch {}
  try { $net=(Test-NetConnection -ComputerName 'download.windowsupdate.com' -Port 80 -WarningAction SilentlyContinue).TcpTestSucceeded } catch { $net='unknown' }
  "Failed: $m`r`nInternet reachability of download.windowsupdate.com:80 from the device: $net" + $(if($wsus){"`r`nThis device is told to use the WSUS server $wsus"}else{''}) | Out-File $log -Encoding utf8
}
New-Item -ItemType File (Join-Path $dir 'wu.done') -Force | Out-Null
'@ | Set-Content -Path $ps1 -Encoding UTF8
try {
  $act=New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$ps1`""
  $pri=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
  Register-ScheduledTask -TaskName $name -Action $act -Principal $pri -Force | Out-Null
  Start-ScheduledTask -TaskName $name
} catch { "Could not start the update task. The account used for this device needs local administrator rights. $($_.Exception.Message)"; exit 1 }
$limit=(Get-Date).AddMinutes(28)
while(-not (Test-Path $done) -and (Get-Date) -lt $limit){ Start-Sleep -Seconds 5 }
if(Test-Path $done){ Get-Content $log } else { 'Still running in the background (task ITCenteral-InstallUpdates). Check again later.' }
if(Test-Path $done){ Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue; Remove-Item $ps1,$done -ErrorAction SilentlyContinue }
""",
                        "linux": lambda p: "if command -v apt-get >/dev/null; then DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get -y -o Dpkg::Options::=--force-confold upgrade; elif command -v dnf >/dev/null; then dnf -y upgrade; elif command -v zypper >/dev/null; then zypper -n update; elif command -v apk >/dev/null; then apk upgrade; fi",
                        "macos": lambda p: "softwareupdate -i -a --no-scan 2>&1 || softwareupdate -i -a 2>&1"},
    "reboot": {"title": "Reboot", "role": "admin", "params": [{"name": "delay", "default": 1}], "danger": True,
               "windows": lambda p: f"shutdown.exe /r /t {_int(p.get('delay'), 0, 60, 1) * 60} /c \"Reboot requested via ITCenteral\"",
               "linux": lambda p: f"shutdown -r +{_int(p.get('delay'), 0, 60, 1)} 'Reboot requested via ITCenteral'",
               "macos": lambda p: f"shutdown -r +{_int(p.get('delay'), 1, 60, 1)}"},
    "shutdown": {"title": "Shut down", "role": "admin", "params": [{"name": "delay", "default": 1}], "danger": True,
                 "windows": lambda p: f"shutdown.exe /s /t {_int(p.get('delay'), 0, 60, 1) * 60}",
                 "linux": lambda p: f"shutdown -h +{_int(p.get('delay'), 0, 60, 1)}",
                 "macos": lambda p: f"shutdown -h +{_int(p.get('delay'), 1, 60, 1)}"},
    "cancel_shutdown": {"title": "Cancel pending reboot/shutdown", "role": "technician", "params": [],
                        "windows": lambda p: "shutdown.exe /a", "linux": lambda p: "shutdown -c",
                        "macos": lambda p: "killall shutdown"},
    "lock_screen": {"title": "Sleep display / lock", "role": "technician", "params": [],
                    "windows": lambda p: "rundll32.exe user32.dll,LockWorkStation; 'Lock requested (affects interactive session only)'",
                    "linux": lambda p: "loginctl lock-sessions", "macos": lambda p: "pmset displaysleepnow"},
    "users": {"root": False, "title": "Local users & admins", "role": "viewer", "params": [],
              "windows": lambda p: "Get-LocalUser | Select Name,Enabled,LastLogon | Format-Table -Auto | Out-String; 'Administrators:'; Get-LocalGroupMember Administrators | Select Name | Format-Table | Out-String",
              "linux": lambda p: "awk -F: '$3>=1000||$3==0{print $1\":\"$3\":\"$7}' /etc/passwd; echo; getent group sudo wheel",
              "macos": lambda p: "dscl . list /Users | grep -v '^_'; dscl . -read /Groups/admin GroupMembership"},
    "listening": {"title": "Listening ports", "role": "viewer", "params": [],
                  "windows": lambda p: "Get-NetTCPConnection -State Listen | Sort LocalPort | Select LocalAddress,LocalPort,@{n='Process';e={(Get-Process -Id $_.OwningProcess).Name}} | Format-Table -Auto | Out-String",
                  "linux": lambda p: "ss -tulpn 2>/dev/null | head -80", "macos": lambda p: "lsof -iTCP -sTCP:LISTEN -nP | head -80"},
    "mdm_profiles": {"title": "Configuration profiles / MDM enrollment", "role": "viewer", "params": [],
                     "macos": lambda p: "profiles status -type enrollment; profiles list 2>&1 | head -80",
                     "windows": lambda p: "dsregcmd /status | Select-String -Pattern 'AzureAdJoined|DomainJoined|MdmUrl|TenantName' | Out-String",
                     "linux": lambda p: "echo 'No profile system on Linux'; ls /etc/itcenteral 2>/dev/null"},
}


def catalog(os_family: str) -> list[dict]:
    return [{"id": k, "title": v["title"], "role": v["role"], "params": v["params"], "danger": v.get("danger", False)}
            for k, v in ACTIONS.items() if os_family in v]


def build(action: str, os_family: str, params: dict) -> tuple[str, dict]:
    spec = ACTIONS.get(action)
    if not spec or os_family not in spec:
        raise UserError("Unknown action for this OS")
    for prm in spec["params"]:
        if prm.get("required") and not params.get(prm["name"]):
            raise UserError(f"Missing parameter: {prm['name']}")
    return spec[os_family](params), spec


def execute(device: dict, action: str, params: dict) -> connectors.Result:
    cmd, spec = build(action, device["os_family"], params)
    c = connectors.connect(device)
    try:
        return c.run(cmd, timeout=spec.get("timeout", 120), sudo=spec.get("root", True))  # read-only actions run unprivileged
    finally:
        c.close()


def run_script(device: dict, script: str, timeout: int = 300) -> connectors.Result:
    if len(script) > 20000:
        raise UserError("Script too large")
    c = connectors.connect(device)
    try:
        return c.run(script, timeout=timeout, sudo=True)
    finally:
        c.close()


def remediate(device: dict, check_id: str) -> connectors.Result:
    cmd = compliance.remediation_command(check_id)
    if not cmd or compliance.CHECKS[check_id][0] != device["os_family"]:
        raise UserError("No automated remediation for this check")
    if device["os_family"] == "windows":  # surface the real reason instead of a bare "exit code 1"
        cmd = ("$ErrorActionPreference='Stop'; try { " + cmd + "; 'Done.' } catch { Write-Output ('Failed: ' + $_.Exception.Message); exit 1 }")
    c = connectors.connect(device)
    try:
        return c.run(cmd, timeout=120, sudo=True)
    finally:
        c.close()


_DENIED = re.compile(r"access is denied|unauthorizedaccess|permission denied|operation not permitted|a password is required|not in the sudoers|must be root|requires root", re.I)


HRESULT_HINTS = {
    "80072ee2": "Windows Update could not reach Microsoft's update servers in time (timeout). Check that the device has internet access and working DNS, that no proxy or firewall blocks *.update.microsoft.com, and, if the device uses WSUS, that the WSUS server is reachable. A system-wide proxy can be reset with: netsh winhttp reset proxy",
    "80072ee7": "The update server name could not be resolved. Check the device's DNS settings (and the WSUS address if one is configured).",
    "80072efd": "The connection to the update server was refused or blocked. Check the firewall and proxy settings.",
    "80072efe": "The connection to the update server was interrupted. Retry; check the network and any proxy.",
    "80072f8f": "The device clock is wrong, so Windows Update refuses the secure connection. Fix the date and time, then retry.",
    "8024402c": "Windows Update could not find its server (proxy or DNS problem; also seen with an unreachable WSUS).",
    "80244022": "The update server answered 503 (busy). Retry in a few minutes.",
    "80070005": "Access denied. Run this with a local administrator account.",
    "8024a105": "Windows Update is busy or in a bad state; restart the Windows Update service (wuauserv) and retry.",
    "80240438": "No network connection reaches the Windows Update service; check the internet connection and proxy.",
    "800706ba": "The RPC server is unavailable: the Windows Firewall or a service on the device is blocking remote management.",
}
_HRESULT = re.compile(r"0x([0-9a-f]{8})", re.I)


def error_hint(output: str) -> str:
    """A plain-language next step for a known Windows error code in the output (e.g. 0x80072EE2)."""
    for m in _HRESULT.finditer(output or ""):
        h = HRESULT_HINTS.get(m.group(1).lower())
        if h:
            return h
    return ""


def privilege_hint(device: dict, output: str) -> str:
    """A plain-language next step when a command failed because the saved account lacks rights."""
    if not _DENIED.search(output or ""):
        return ""
    if device["os_family"] == "windows":
        return ("The account saved for this device is not allowed to do this. Use a local administrator or domain admin. "
                "For a local (non-domain) account that is an administrator, also set LocalAccountTokenFilterPolicy=1 "
                "(HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System) so remote sessions are not stripped of admin rights.")
    return "The account saved for this device is not allowed to do this. Use root, or an account with passwordless sudo (or save its sudo password on the credential)."


# ------------------------------------------------------------------ software uninstall / update from the device page
_APP_NAME = re.compile(r"^[^\x00-\x1f]{1,200}$")


def software_command(device: dict, name: str, action: str) -> str:
    """Command that uninstalls or updates one program that ITCenteral already inventoried on the device."""
    if action not in ("uninstall", "update"):
        raise UserError("Unknown action")
    if not _APP_NAME.match(name):
        raise UserError("Unsupported software name")
    fam = device["os_family"]
    verb = {"uninstall": "uninstall", "update": "update"}[action]
    if fam == "linux":
        from . import deploy
        if not deploy.PKG_RE.match(name):
            raise UserError("This entry is not a package-manager package, so it cannot be changed from here")
        return deploy.build_command("linux", {"type": "pkg", "name": name}, verb)
    if fam == "macos":
        from . import deploy
        if name.startswith("brew:"):
            return deploy.build_command("macos", {"type": "brew", "name": name[5:]}, verb)
        if action == "update":
            raise UserError("Updates for this Mac app come from the App Store or the app itself. Homebrew apps can be updated here.")
        if not re.match(r"^[A-Za-z0-9 ._+\-]{1,80}$", name):
            raise UserError("Unsupported app name")
        q = shlex.quote(f"/Applications/{name}.app")
        return f"[ -d {q} ] || {{ echo 'Not found in /Applications'; exit 4; }}; rm -rf {q} && echo 'Removed {name}.app'"
    if fam == "windows":
        n = name.replace("'", "''")
        if action == "update":
            return (f"$n='{n}'; if(-not (Get-Command winget -ErrorAction SilentlyContinue)){{'winget is not available on this device, so it cannot be updated from here. Update it with its own updater or deploy a newer installer.'; exit 5}}; "
                    "winget upgrade --exact --name $n --silent --accept-source-agreements --accept-package-agreements")
        return (f"$n='{n}'; $keys='HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'; "
                "$a=Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -eq $n } | Select-Object -First 1; "
                "if(-not $a){'Not found in the installed programs list (it may be installed per user, or already removed).'; exit 4}; "
                "if($a.PSChildName -match '^\\{[0-9A-Fa-f-]{36}\\}$'){ $p=Start-Process msiexec.exe -ArgumentList '/x',$a.PSChildName,'/qn','/norestart' -Wait -PassThru; exit $p.ExitCode } "
                "elseif($a.QuietUninstallString){ $p=Start-Process cmd.exe -ArgumentList '/c',$a.QuietUninstallString -Wait -PassThru; exit $p.ExitCode } "
                "else {'This program has no silent uninstaller. Remove it in Settings > Apps on the device, or deploy a script package.'; exit 5}")
    raise UserError("Unsupported device type")
