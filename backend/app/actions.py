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
    "services": {"title": "List services", "role": "viewer", "params": [],
                 "windows": lambda p: "Get-Service | Sort-Object Status,Name | Select Name,DisplayName,Status,StartType | Format-Table -Auto | Out-String -Width 200",
                 "linux": lambda p: "systemctl list-units --type=service --all --no-pager --plain | head -300",
                 "macos": lambda p: "launchctl list | head -300"},
    "processes": {"title": "Top processes", "role": "viewer", "params": [],
                  "windows": lambda p: "Get-Process | Sort-Object CPU -Desc | Select -First 30 Name,Id,CPU,@{n='MB';e={[int]($_.WS/1MB)}} | Format-Table -Auto | Out-String",
                  "linux": lambda p: "ps aux --sort=-%cpu | head -31",
                  "macos": lambda p: "ps aux -r | head -31"},
    "disk": {"title": "Disk usage", "role": "viewer", "params": [],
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
                        "windows": lambda p: r"""$ProgressPreference='SilentlyContinue'
$s=New-Object -ComObject Microsoft.Update.Session; $se=$s.CreateUpdateSearcher(); $r=$se.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
if($r.Updates.Count -eq 0){'No updates pending';exit 0}
$c=New-Object -ComObject Microsoft.Update.UpdateColl; $r.Updates | % { if(-not $_.InstallationBehavior.CanRequestUserInput){[void]$c.Add($_)} }
$d=$s.CreateUpdateDownloader(); $d.Updates=$c; [void]$d.Download()
$i=$s.CreateUpdateInstaller(); $i.Updates=$c; $res=$i.Install()
"Installed $($c.Count) update(s). ResultCode=$($res.ResultCode) RebootRequired=$($res.RebootRequired)"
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
    "users": {"title": "Local users & admins", "role": "viewer", "params": [],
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
        return c.run(cmd, timeout=spec.get("timeout", 120), sudo=True)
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
    c = connectors.connect(device)
    try:
        return c.run(cmd, timeout=120, sudo=True)
    finally:
        c.close()
