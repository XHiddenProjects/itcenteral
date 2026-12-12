"""Inventory + security-posture collection for Windows, Linux and macOS (read-only commands)."""
import json
import re
import time

from . import connectors, db, names

# --------------------------------------------------------------------------- Windows
WIN_SCRIPT = r"""
$ProgressPreference='SilentlyContinue'
$script:errs=@()
function S($n,[scriptblock]$b){ try { $ErrorActionPreference='Stop'; & $b } catch { $script:errs += ($n + ': ' + $_.Exception.Message) } finally { $ErrorActionPreference='Continue' } }
$os=$null;$cs=$null;$bios=$null;$cpu=$null;$disks=@();$nics=@();$sw=@();$hot=@();$svc=@();$feat=@();$mp=$null;$sec=@{};
S 'os' { $script:os=Get-CimInstance Win32_OperatingSystem; $script:cs=Get-CimInstance Win32_ComputerSystem }
S 'bios' { $script:bios=Get-CimInstance Win32_BIOS; $script:cpu=@(Get-CimInstance Win32_Processor)[0] }
S 'disks' { $script:disks=@(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | % { @{drive=$_.DeviceID; fs=$_.FileSystem; size_gb=[math]::Round($_.Size/1GB,1); free_gb=[math]::Round($_.FreeSpace/1GB,1)} }) }
S 'nics' { $script:nics=@(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=true" | % { @{name=[string]$_.Description; mac=[string]$_.MACAddress; ips=@($_.IPAddress); gw=@($_.DefaultIPGateway); dns=@($_.DNSServerSearchOrder)} }) }
S 'software' { $paths='HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'; $script:sw=@(Get-ItemProperty $paths -ErrorAction SilentlyContinue | ? {$_.DisplayName} | % { @{name=[string]$_.DisplayName; version=[string]$_.DisplayVersion; publisher=[string]$_.Publisher} }) }
S 'hotfixes' { $script:hot=@(Get-HotFix | % { @{id=[string]$_.HotFixID; installed=[string]$_.InstalledOn} }) }
S 'services' { $script:svc=@(Get-CimInstance Win32_Service | % { @{name=[string]$_.Name; display=[string]$_.DisplayName; state=[string]$_.State; start=[string]$_.StartMode} }) }
S 'features' { if(Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue){ $script:feat=@(Get-WindowsFeature | ? Installed | % { [string]$_.Name }) } }
S 'defender' { $script:mp=Get-MpComputerStatus }
$ts='HKLM:\System\CurrentControlSet\Control\Terminal Server'
$sec=@{firewall=@();bitlocker=@();local_admins=@()}
S 'firewall' { $sec.firewall=@(Get-NetFirewallProfile | % { @{name=[string]$_.Name; enabled=[bool]$_.Enabled} }) }
S 'defender2' { if($mp){ $sec.defender=@{enabled=$mp.AntivirusEnabled; realtime=$mp.RealTimeProtectionEnabled; sig_age_days=$mp.AntivirusSignatureAge} } }
S 'bitlocker' { $sec.bitlocker=@(Get-BitLockerVolume | % { @{mount=[string]$_.MountPoint; protected=([string]$_.ProtectionStatus -eq 'On')} }) }
S 'smb1' { $sec.smb1=(Get-SmbServerConfiguration).EnableSMB1Protocol }
S 'rdp' { $sec.rdp_enabled=((Get-ItemProperty $ts).fDenyTSConnections -eq 0); $sec.rdp_nla=((Get-ItemProperty "$ts\WinStations\RDP-Tcp").UserAuthentication -eq 1) }
S 'uac' { $sec.uac=((Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System).EnableLUA -eq 1) }
S 'guest' { $sec.guest_enabled=(Get-LocalUser -Name Guest).Enabled }
S 'admins' { $sec.local_admins=@(Get-LocalGroupMember -Group Administrators | % { [string]$_.Name }) }
S 'autologon' { $sec.autologon=((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon').AutoAdminLogon -eq '1') }
S 'secureboot' { $sec.secure_boot=Confirm-SecureBootUEFI }
S 'reboot' { $sec.reboot_pending=(Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') }
$up=$null; if($os -and $os.LastBootUpTime){ $up=[int]((Get-Date)-$os.LastBootUpTime).TotalSeconds }
$info=@{
 hostname=[string]$env:COMPUTERNAME; os_name=[string]$os.Caption; os_version=[string]$os.Version; build=[string]$os.BuildNumber; arch=[string]$os.OSArchitecture
 manufacturer=[string]$cs.Manufacturer; model=[string]$cs.Model; serial=[string]$bios.SerialNumber; cpu=[string]$cpu.Name; cores=$cs.NumberOfLogicalProcessors
 ram_mb=$(if($cs.TotalPhysicalMemory){[int]($cs.TotalPhysicalMemory/1MB)}else{$null}); domain=[string]$cs.Domain; domain_joined=$cs.PartOfDomain; domain_role=$cs.DomainRole
 uptime_s=$up; disks=$disks; nics=$nics; hotfixes=$hot; services=$svc; features=$feat
}
$res=@{info=$info; security=$sec; software=$sw; errors=@($script:errs)}
try { $json = $res | ConvertTo-Json -Depth 7 -Compress } catch { $json = (@{info=@{hostname=[string]$env:COMPUTERNAME}; security=@{}; software=@(); errors=@($script:errs + ('json: ' + $_.Exception.Message))} | ConvertTo-Json -Depth 4 -Compress) }
[Console]::Out.Write($json)
"""

# --------------------------------------------------------------------------- Linux
LINUX_SCRIPT = r"""
echo '###os'; cat /etc/os-release 2>/dev/null
echo '###kernel'; uname -r
echo '###host'; hostname -f 2>/dev/null || hostname
echo '###macs'; for n in /sys/class/net/*; do [ -e "$n/address" ] && echo "$(basename $n) $(cat $n/address 2>/dev/null)"; done
echo '###cpu'
if command -v lscpu >/dev/null 2>&1; then lscpu 2>/dev/null | grep -E '^(Model name|CPU\(s\)):'
else echo "CPU(s): $(nproc 2>/dev/null || grep -c '^processor' /proc/cpuinfo 2>/dev/null)"; grep -m1 'model name' /proc/cpuinfo 2>/dev/null | sed 's/model name[[:space:]]*:/Model name:/'; fi
echo '###mem'; grep -E '^MemTotal' /proc/meminfo
echo '###uptime'; cut -d' ' -f1 /proc/uptime
echo '###hw'; for f in sys_vendor product_name product_serial; do cat /sys/class/dmi/id/$f 2>/dev/null || echo; done
echo '###disks'; df -PT -x tmpfs -x devtmpfs -x squashfs -x overlay 2>/dev/null | tail -n +2
echo '###nics'; ip -o addr show 2>/dev/null | awk '{print $2,$3,$4}'
echo '###pkgs'
if command -v dpkg-query >/dev/null; then dpkg-query -W -f='${binary:Package}\t${Version}\t${source:Package}\t${source:Version}\n' 2>/dev/null
elif command -v rpm >/dev/null; then rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{NAME}\t%{VERSION}-%{RELEASE}\n' 2>/dev/null
elif command -v apk >/dev/null; then apk list -I 2>/dev/null | sed -E 's/^(.+)-([0-9][^ ]*) .*/\1\t\2\t\1\t\2/'; fi
echo '###ssh'; sshd -T 2>/dev/null | grep -E '^(permitrootlogin|passwordauthentication|permitemptypasswords|x11forwarding|protocol) '
echo '###fw'; (ufw status 2>/dev/null | head -1; firewall-cmd --state 2>/dev/null; echo "nft:$(nft list ruleset 2>/dev/null | wc -l)"; echo "ipt:$(iptables -S 2>/dev/null | wc -l)")
echo '###mac'; getenforce 2>/dev/null; (aa-enabled 2>/dev/null && echo apparmor)
echo '###uid0'; awk -F: '$3==0{print $1}' /etc/passwd
echo '###emptypw'; awk -F: '($2==""){print $1}' /etc/shadow 2>/dev/null
echo '###updates'; (apt list --upgradable 2>/dev/null | tail -n +2 | wc -l) 2>/dev/null
echo '###reboot'; [ -f /var/run/reboot-required ] && echo yes || echo no
echo '###failed'; systemctl --failed --no-legend 2>/dev/null | awk '{print $2}'
echo '###autoupd'; (systemctl is-enabled unattended-upgrades dnf-automatic.timer apt-daily-upgrade.timer 2>/dev/null)
echo '###ntp'; timedatectl show -p NTPSynchronized --value 2>/dev/null
echo '###crypt'; lsblk -rno TYPE 2>/dev/null | grep -c crypt
echo '###sudoers'; getent group sudo wheel 2>/dev/null | cut -d: -f4
"""

# --------------------------------------------------------------------------- macOS
MAC_SCRIPT = r"""
echo '###sw'; sw_vers
echo '###host'; scutil --get LocalHostName 2>/dev/null; hostname -s 2>/dev/null; hostname
echo '###hw'; system_profiler SPHardwareDataType 2>/dev/null
echo '###boot'; sysctl -n kern.boottime
echo '###disks'; df -P -k /System/Volumes/Data / 2>/dev/null | tail -n +2
echo '###nics'; ifconfig 2>/dev/null | awk '/^[a-z]/{i=$1} /inet /{print i,$2}'
echo '###macs'; ifconfig 2>/dev/null | awk '/^[a-z]/{i=$1} /ether /{print i,$2}'
echo '###apps'
for a in /Applications/*.app /Applications/Utilities/*.app /System/Applications/*.app; do
  [ -d "$a" ] || continue
  v=$(defaults read "$a/Contents/Info" CFBundleShortVersionString 2>/dev/null)
  printf '%s\t%s\n' "$(basename "$a" .app)" "$v"
done
echo '###brew'; for b in /opt/homebrew/bin/brew /usr/local/bin/brew; do [ -x $b ] && $b list --versions 2>/dev/null && break; done
echo '###fv'; fdesetup status 2>/dev/null
echo '###sip'; csrutil status 2>/dev/null
echo '###gk'; spctl --status 2>/dev/null
echo '###fw'; /usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>/dev/null; /usr/libexec/ApplicationFirewall/socketfilterfw --getstealthmode 2>/dev/null
echo '###autoupd'; for k in AutomaticCheckEnabled AutomaticallyInstallMacOSUpdates CriticalUpdateInstall; do echo "$k=$(defaults read /Library/Preferences/com.apple.SoftwareUpdate $k 2>/dev/null)"; done
echo '###remote'; systemsetup -getremotelogin 2>/dev/null
echo '###mdm'; profiles status -type enrollment 2>/dev/null
echo '###admins'; dscl . -read /Groups/admin GroupMembership 2>/dev/null
echo '###guest'; defaults read /Library/Preferences/com.apple.loginwindow GuestEnabled 2>/dev/null
"""


def sections(text: str) -> dict[str, str]:
    out, cur, buf = {}, None, []
    for line in text.splitlines():
        if line.startswith("###"):
            if cur is not None:
                out[cur] = "\n".join(buf).strip("\n")
            cur, buf = line[3:].strip(), []
        else:
            buf.append(line)
    if cur is not None:
        out[cur] = "\n".join(buf).strip("\n")
    return out


def as_list(x):
    if x is None:
        return []
    return x if isinstance(x, list) else [x]


def _int(s, default=0):
    try:
        return int(str(s).strip())
    except (TypeError, ValueError):
        return default


def _build_nics(ip_rows: list[tuple[str, str]], mac_text: str) -> list[dict]:
    """Group addresses per interface and attach each interface's MAC address."""
    macs = {}
    for ln in mac_text.splitlines():
        p = ln.split()
        if len(p) == 2 and names.norm_mac(p[1]) and names.norm_mac(p[1]) != "00:00:00:00:00:00":
            macs[p[0].rstrip(":")] = names.norm_mac(p[1])
    nics: dict[str, dict] = {}
    for name, ip in ip_rows:
        name = name.rstrip(":")
        nics.setdefault(name, {"name": name, "ips": [], "mac": macs.get(name, "")})["ips"].append(ip)
    return list(nics.values())


def primary_mac(info: dict) -> str:
    """MAC of the first interface that has a routable IPv4 address (falls back to any MAC)."""
    nics = [n for n in info.get("nics", []) if n.get("mac")]
    for n in nics:
        if any(ip and ":" not in ip and not str(ip).startswith(("127.", "169.254.")) for ip in (n.get("ips") or [])):
            return names.norm_mac(n["mac"])
    return names.norm_mac(nics[0]["mac"]) if nics else ""


# --------------------------------------------------------------------------- parsers
def parse_windows(stdout: str) -> dict:
    start = stdout.find("{")
    if start < 0:
        raise connectors.ConnectError("Windows collector returned no data")
    data = json.loads(stdout[start:])
    info, sec = data.get("info") or {}, data.get("security") or {}
    errs = [str(e) for e in as_list(data.get("errors"))]
    if not info.get("os_name") and not info.get("services") and not info.get("disks"):
        raise connectors.ConnectError("The computer answered but Windows would not report its inventory (" + ("; ".join(errs)[:300] or "no details") + ")")
    info["scan_warnings"] = errs[:20]
    for k in ("disks", "nics", "hotfixes", "services", "features"):
        info[k] = as_list(info.get(k))
    for k in ("firewall", "bitlocker", "local_admins"):
        sec[k] = as_list(sec.get(k))
    info["os_family"] = "windows"
    info["hostname"] = names.short_name(info.get("hostname", ""))
    for n in info["nics"]:
        n["mac"] = names.norm_mac(n.get("mac") or "")
    info["mac"] = primary_mac(info)
    info["is_server"] = _int(info.get("domain_role")) >= 2 or "server" in (info.get("os_name") or "").lower()
    sw = [{"name": s.get("name"), "version": s.get("version") or "", "publisher": s.get("publisher") or "",
           "source_name": None, "source_version": None} for s in as_list(data.get("software"))]
    # newest hotfix age (days)
    ages = []
    for h in info["hotfixes"]:
        m = re.search(r"(\d{4})-(\d{2})-(\d{2})|(\d{1,2})/(\d{1,2})/(\d{4})", h.get("installed") or "")
        if m:
            try:
                import datetime as dt
                d = dt.date(int(m[1]), int(m[2]), int(m[3])) if m[1] else dt.date(int(m[6]), int(m[4]), int(m[5]))
                ages.append((dt.date.today() - d).days)
            except ValueError:
                pass
    sec["hotfix_newest_days"] = min(ages) if ages else None
    return {"info": info, "security": sec, "software": sw}


def parse_linux(stdout: str) -> dict:
    s = sections(stdout)
    osr = dict(re.findall(r'^([A-Z_]+)=(?:"?)(.*?)(?:"?)$', s.get("os", ""), re.M))
    mem = re.search(r"(\d+)", s.get("mem", ""))
    cpu = re.search(r"Model name:\s*(.+)", s.get("cpu", ""))
    cores = re.search(r"CPU\(s\):\s*(\d+)", s.get("cpu", ""))
    hw = (s.get("hw", "").split("\n") + ["", "", ""])[:3]
    disks = []
    for ln in s.get("disks", "").splitlines():
        p = ln.split()
        if len(p) >= 7:
            disks.append({"drive": p[6], "fs": p[1], "size_gb": round(_int(p[2]) / 1048576, 1),
                          "free_gb": round(_int(p[4]) / 1048576, 1)})
    nics = _build_nics([(p[0], p[2]) for p in (l.split() for l in s.get("nics", "").splitlines())
                        if len(p) >= 3 and p[0] != "lo" and p[1] in ("inet", "inet6")], s.get("macs", ""))
    sw = []
    for ln in s.get("pkgs", "").splitlines():
        p = ln.split("\t")
        if len(p) >= 2 and p[0]:
            sw.append({"name": p[0], "version": p[1], "publisher": "",
                       "source_name": (p[2] if len(p) > 2 else p[0]) or p[0],
                       "source_version": (p[3] if len(p) > 3 and p[3] else p[1])})
    ssh = {k: v for k, v in (l.split(" ", 1) for l in s.get("ssh", "").splitlines() if " " in l)}
    fw = s.get("fw", "")
    def _count(tag: str) -> int:
        m = re.search(tag + r":\s*(\d+)", fw)   # BSD/macOS wc -l pads with spaces
        return _int(m.group(1)) if m else 0
    fw_active = ("Status: active" in fw) or ("running" in fw) or _count("nft") > 5 or _count("ipt") > 3
    mac = s.get("mac", "")
    autoupd = [l.strip() for l in s.get("autoupd", "").splitlines()]
    info = {
        "os_family": "linux", "hostname": names.short_name((s.get("host", "").strip().splitlines() or [""])[0]),
        "fqdn": (s.get("host", "").strip().splitlines() or [""])[0].strip(), "os_name": osr.get("PRETTY_NAME", "Linux"),
        "os_id": osr.get("ID", "").lower(), "os_version": osr.get("VERSION_ID", ""), "kernel": s.get("kernel", "").strip(),
        "manufacturer": hw[0].strip(), "model": hw[1].strip(), "serial": hw[2].strip(),
        "cpu": cpu.group(1).strip() if cpu else "", "cores": _int(cores.group(1)) if cores else 0,
        "ram_mb": _int(mem.group(1)) // 1024 if mem else 0, "uptime_s": int(float((s.get("uptime", "0").split() or ["0"])[0])),
        "disks": disks, "nics": nics, "is_server": True,
    }
    info["mac"] = primary_mac(info)
    sec = {
        "ssh": ssh, "firewall_active": fw_active, "selinux": mac.splitlines()[0] if mac else "",
        "apparmor": "apparmor" in mac, "uid0": [x for x in s.get("uid0", "").split() if x],
        "empty_pw": [x for x in s.get("emptypw", "").split() if x],
        "updates_pending": _int(s.get("updates")), "reboot_required": s.get("reboot", "").strip() == "yes",
        "failed_units": [x for x in s.get("failed", "").split() if x],
        "auto_updates": any(x == "enabled" for x in autoupd),
        "ntp_sync": s.get("ntp", "").strip() == "yes", "disk_encrypted": _int(s.get("crypt")) > 0,
        "sudoers": [x for x in s.get("sudoers", "").replace("\n", ",").split(",") if x],
    }
    return {"info": info, "security": sec, "software": sw}


def parse_macos(stdout: str) -> dict:
    s = sections(stdout)
    sv = dict(re.findall(r"^(\w+):\s*(.+)$", s.get("sw", ""), re.M))
    hw = dict((k.strip(), v.strip()) for k, v in re.findall(r"^\s*([\w /()]+):\s*(.+)$", s.get("hw", ""), re.M))
    boot = re.search(r"sec\s*=\s*(\d+)", s.get("boot", ""))
    host = names.short_name((s.get("host", "").splitlines() + [""])[0].strip())
    ram = re.search(r"([\d.]+)\s*GB", hw.get("Memory", ""))
    disks = []
    for ln in s.get("disks", "").splitlines():
        p = ln.split()
        if len(p) >= 6:
            disks.append({"drive": p[-1], "fs": "apfs", "size_gb": round(_int(p[1]) / 1048576, 1),
                          "free_gb": round(_int(p[3]) / 1048576, 1)})
    nics = _build_nics([(p[0], p[1]) for p in (l.split() for l in s.get("nics", "").splitlines())
                        if len(p) == 2 and not p[1].startswith("127.")], s.get("macs", ""))
    sw, seen = [], set()
    for ln in s.get("apps", "").splitlines():
        p = ln.split("\t")
        if p and p[0] and p[0] not in seen:
            seen.add(p[0])
            sw.append({"name": p[0], "version": p[1] if len(p) > 1 else "", "publisher": "", "source_name": None,
                       "source_version": None})
    for ln in s.get("brew", "").splitlines():
        p = ln.split()
        if len(p) >= 2:
            sw.append({"name": f"brew:{p[0]}", "version": p[-1], "publisher": "Homebrew", "source_name": None,
                       "source_version": None})
    fw = s.get("fw", "").lower()
    au = dict(re.findall(r"(\w+)=(\S*)", s.get("autoupd", "")))
    info = {
        "os_family": "macos", "hostname": host or names.short_name((s.get("host", "").splitlines() or [""])[-1]),
        "os_name": f"{sv.get('ProductName', 'macOS')} {sv.get('ProductVersion', '')}".strip(),
        "os_version": sv.get("ProductVersion", ""), "build": sv.get("BuildVersion", ""),
        "manufacturer": "Apple", "model": hw.get("Model Name", "") or hw.get("Model Identifier", ""),
        "serial": hw.get("Serial Number (system)", ""), "cpu": hw.get("Chip", "") or hw.get("Processor Name", ""),
        "cores": _int(re.search(r"\d+", hw.get("Total Number of Cores", "0")).group(0)) if re.search(r"\d+", hw.get("Total Number of Cores", "0")) else 0,
        "ram_mb": int(float(ram.group(1)) * 1024) if ram else 0,
        "uptime_s": int(time.time()) - int(boot.group(1)) if boot else 0, "disks": disks, "nics": nics, "is_server": False,
    }
    info["mac"] = primary_mac(info)
    sec = {
        "filevault": "filevault is on" in s.get("fv", "").lower(), "sip": "enabled" in s.get("sip", "").lower(),
        "gatekeeper": "enabled" in s.get("gk", "").lower(),
        "firewall": "enabled" in fw.split("stealth")[0] or "state = 1" in fw.split("stealth")[0],
        "stealth": "stealth mode is on" in fw or "stealth mode enabled" in fw,
        "auto_check": au.get("AutomaticCheckEnabled") == "1", "auto_install": au.get("AutomaticallyInstallMacOSUpdates") == "1",
        "critical_updates": au.get("CriticalUpdateInstall") == "1",
        "remote_login": "on" in s.get("remote", "").lower().split(":")[-1],
        "mdm_enrolled": bool(re.search(r"MDM enrollment:\s*Yes", s.get("mdm", ""), re.I)),
        "admins": re.findall(r"[\w.\-]+", s.get("admins", "").split(":", 1)[-1]) if s.get("admins") else [],
        "guest": s.get("guest", "").strip() == "1",
    }
    return {"info": info, "security": sec, "software": sw}


# --------------------------------------------------------------------------- entry points
def collect(device: dict) -> dict:
    c = connectors.connect(device)
    try:
        fam = device["os_family"]
        if fam == "windows":
            r = c.run(WIN_SCRIPT, timeout=180)
            if not r.out.strip():
                raise connectors.ConnectError(r.err.strip()[:300] or f"The agent ran the inventory script but it printed nothing (exit code {r.rc}). See agent.log on the computer.")
            return parse_windows(r.out)
        script, parser = (LINUX_SCRIPT, parse_linux) if fam == "linux" else (MAC_SCRIPT, parse_macos)
        r = c.run(script, timeout=240, sudo=True)
        if not r.out.strip() or ("sudo" in r.err and "###os" not in r.out and "###sw" not in r.out):
            r = c.run(script, timeout=240, sudo=False)  # fall back to unprivileged read
        if not r.out.strip():
            raise connectors.ConnectError(r.err.strip()[:300] or "Empty response from host")
        return parser(r.out)
    finally:
        c.close()


def store(device_id: int, data: dict) -> None:
    now = time.time()
    db.update("devices", device_id, info=json.dumps(data["info"]), security=json.dumps(data["security"]),
              status="online", last_seen=now, last_scan=now)
    db.run("DELETE FROM software WHERE device_id=?", (device_id,))
    cx = db.conn()
    cx.execute("BEGIN")
    try:
        cx.executemany(
            "INSERT INTO software(device_id,name,version,publisher,source_name,source_version) VALUES(?,?,?,?,?,?)",
            [(device_id, s["name"], s["version"], s["publisher"], s["source_name"], s["source_version"])
             for s in data["software"]])
        cx.execute("COMMIT")
    except Exception:
        cx.execute("ROLLBACK")
        raise


def scan_device(device: dict) -> dict:
    try:
        data = collect(device)
    except Exception:
        # A failed scan is not proof that the computer is down: if its agent has reported in recently the device is online and the scan itself failed.
        from . import agent
        d = db.one("SELECT * FROM devices WHERE id=?", (device["id"],)) or device
        db.update("devices", device["id"], status="online" if agent.online(d) else "offline")
        raise
    store(device["id"], data)
    return data
