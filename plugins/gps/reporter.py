"""Install scripts for the on-device location reporter (Windows, Linux, macOS).

The reporter is a tiny script that runs in the background, reads the device's own location service, posts it to
/api/pub/gps/report with the device's token, and locks the screen when the server says the device is stolen.
The installer also turns the operating system's location service on (the "force location" part).
"""
import base64
import re

SERVER_RX = re.compile(r"^https?://[A-Za-z0-9.\-]+(:\d{1,5})?(/[A-Za-z0-9._~/-]*)?$|^https?://\[[0-9A-Fa-f:]+\](:\d{1,5})?$")
TOKEN_RX = re.compile(r"^gpt_[A-Za-z0-9_-]{20,64}$")


def check(server: str, token: str) -> tuple[str, str]:
    server = (server or "").strip().rstrip("/")
    if not SERVER_RX.match(server):
        raise ValueError("Server address must look like http://192.168.1.10:8787 or https://itc.example.com")
    if not TOKEN_RX.match(token or ""):
        raise ValueError("Bad token")
    return server, token


WIN_REPORTER = r"""$ErrorActionPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocol]::Tls12
$Server = '@SERVER@'; $Token = '@TOKEN@'
function Get-Fix {
  try {
    Add-Type -AssemblyName System.Device
    $w = New-Object System.Device.Location.GeoCoordinateWatcher([System.Device.Location.GeoPositionAccuracy]::Default)
    [void]$w.TryStart($false, [TimeSpan]::FromSeconds(8))
    for ($i = 0; $i -lt 12 -and $w.Position.Location.IsUnknown; $i++) { Start-Sleep -Milliseconds 700 }
    $l = $w.Position.Location
    if (-not $l.IsUnknown) { return @{ lat = $l.Latitude; lon = $l.Longitude; acc = $l.HorizontalAccuracy } }
  } catch {}
  return @{}
}
$started = Get-Date
do {
  $body = Get-Fix
  if ($body.acc -ne $null -and [double]::IsNaN([double]$body.acc)) { $body.Remove('acc') }
  $r = $null
  try { $r = Invoke-RestMethod -Method Post -Uri "$Server/api/pub/gps/report" -Headers @{ 'X-Device-Token' = $Token } -ContentType 'application/json' -Body ($body | ConvertTo-Json) -TimeoutSec 20 } catch {}
  if ($r -and $r.lock) { & rundll32.exe user32.dll,LockWorkStation }
  if (-not ($r -and $r.stolen)) { break }
  Start-Sleep -Seconds 15
} while (((Get-Date) - $started).TotalSeconds -lt 100)
"""

WIN_INSTALL = r"""$ErrorActionPreference = 'Stop'
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this in an elevated (Administrator) PowerShell window.' }
$dir = Join-Path $env:ProgramData 'ITCenteral'; New-Item -Force -ItemType Directory $dir | Out-Null
$ps1 = Join-Path $dir 'location.ps1'
[IO.File]::WriteAllBytes($ps1, [Convert]::FromBase64String('@PAYLOAD@'))
# Turn the Windows location service on for everyone and keep it on
$cap = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location'
New-Item -Path $cap -Force | Out-Null; Set-ItemProperty -Path $cap -Name Value -Value 'Allow'
$pol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors'
New-Item -Path $pol -Force | Out-Null; Set-ItemProperty -Path $pol -Name DisableLocation -Value 0 -Type DWord
$app = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy'
New-Item -Path $app -Force | Out-Null; Set-ItemProperty -Path $app -Name LetAppsAccessLocation -Value 1 -Type DWord
Set-Service -Name lfsvc -StartupType Automatic -ErrorAction SilentlyContinue; Start-Service -Name lfsvc -ErrorAction SilentlyContinue
# Run as whoever is signed in (so the screen can be locked and per-user location settings apply): at sign-in and every 2 minutes
$name = 'ITCenteral-Location'
$act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-WindowStyle Hidden -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$ps1`""
$trg = @((New-ScheduledTaskTrigger -AtLogOn), (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 2) -RepetitionDuration (New-TimeSpan -Days 9999)))
$pri = New-ScheduledTaskPrincipal -GroupId 'S-1-5-32-545' -RunLevel Limited
$set = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 3) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $name -Action $act -Trigger $trg -Principal $pri -Settings $set -Force | Out-Null
Start-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
'Location reporter installed (scheduled task ITCenteral-Location). Windows location service is enabled.'
"""

UNIX_REPORTER = r"""#!/bin/sh
SERVER='@SERVER@'; TOKEN='@TOKEN@'
W=$(command -v where-am-i 2>/dev/null || ls /usr/libexec/geoclue-2.0/demos/where-am-i /usr/lib/geoclue-2.0/demos/where-am-i 2>/dev/null | head -n1)
CL=$(command -v CoreLocationCLI 2>/dev/null)
fix() {
  LAT=''; LON=''; ACC=''
  if [ -n "$CL" ]; then
    set -- $(timeout 15 "$CL" -once -format '%latitude %longitude %h_accuracy' 2>/dev/null)
    LAT=$1; LON=$2; ACC=$3
  elif [ -n "$W" ]; then
    OUT=$(timeout 20 "$W" -t 12 2>/dev/null)
    LAT=$(printf '%s\n' "$OUT" | awk '/Latitude:/{gsub(/[^0-9.-]/,"",$2);print $2;exit}')
    LON=$(printf '%s\n' "$OUT" | awk '/Longitude:/{gsub(/[^0-9.-]/,"",$2);print $2;exit}')
    ACC=$(printf '%s\n' "$OUT" | awk '/Accuracy:/{gsub(/[^0-9.-]/,"",$2);print $2;exit}')
  fi
  case "$LAT$LON" in *[!0-9.-]*|'') BODY='{}' ;; *) BODY="{\"lat\":$LAT,\"lon\":$LON${ACC:+,\"acc\":$ACC}}" ;; esac
}
START=$(date +%s)
while :; do
  fix
  RESP=$(curl -fsS -m 20 -X POST "$SERVER/api/pub/gps/report" -H "X-Device-Token: $TOKEN" -H 'Content-Type: application/json' -d "$BODY" 2>/dev/null)
  case "$RESP" in *'"lock": true'*|*'"lock":true'*) @LOCK@ ;; esac
  case "$RESP" in *'"stolen": true'*|*'"stolen":true'*) ;; *) break ;; esac
  [ $(( $(date +%s) - START )) -gt 100 ] && break
  sleep 15
done
"""

LINUX_INSTALL = r"""#!/bin/sh
set -e
[ "$(id -u)" = 0 ] || { echo 'Run this as root (use sudo).' >&2; exit 1; }
install -d -m 755 /usr/local/lib/itcenteral
echo '@PAYLOAD@' | base64 -d > /usr/local/lib/itcenteral/location.sh
chmod 700 /usr/local/lib/itcenteral/location.sh
# Location service: geoclue provides the device's position on Linux
if ! command -v where-am-i >/dev/null 2>&1 && ! ls /usr/libexec/geoclue-2.0/demos/where-am-i /usr/lib/geoclue-2.0/demos/where-am-i >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then DEBIAN_FRONTEND=noninteractive apt-get install -y -qq geoclue-2.0 >/dev/null 2>&1 || true
  elif command -v dnf >/dev/null 2>&1; then dnf install -y -q geoclue2 >/dev/null 2>&1 || true
  elif command -v zypper >/dev/null 2>&1; then zypper -n install geoclue2 >/dev/null 2>&1 || true; fi
fi
systemctl enable --now geoclue >/dev/null 2>&1 || true
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  cat > /etc/systemd/system/itcenteral-location.service <<'UNIT'
[Unit]
Description=ITCenteral location reporter
After=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/local/lib/itcenteral/location.sh
UNIT
  cat > /etc/systemd/system/itcenteral-location.timer <<'UNIT'
[Unit]
Description=ITCenteral location reporter
[Timer]
OnBootSec=1min
OnUnitActiveSec=2min
[Install]
WantedBy=timers.target
UNIT
  systemctl daemon-reload; systemctl enable --now itcenteral-location.timer
else
  echo '*/2 * * * * root /usr/local/lib/itcenteral/location.sh' > /etc/cron.d/itcenteral-location
fi
echo 'Location reporter installed (itcenteral-location timer).'
"""

MAC_INSTALL = r"""#!/bin/sh
set -e
[ "$(id -u)" = 0 ] || { echo 'Run this as root (use sudo).' >&2; exit 1; }
mkdir -p /usr/local/lib/itcenteral
echo '@PAYLOAD@' | base64 -d > /usr/local/lib/itcenteral/location.sh
chmod 700 /usr/local/lib/itcenteral/location.sh
# Turn Location Services on for the Mac
defaults write /var/db/locationd/Library/Preferences/ByHost/com.apple.locationd LocationServicesEnabled -int 1 || true
launchctl kickstart -k system/com.apple.locationd 2>/dev/null || true
cat > /Library/LaunchDaemons/com.itcenteral.location.plist <<'PL'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>com.itcenteral.location</string>
<key>ProgramArguments</key><array><string>/bin/sh</string><string>/usr/local/lib/itcenteral/location.sh</string></array>
<key>StartInterval</key><integer>120</integer><key>RunAtLoad</key><true/>
</dict></plist>
PL
chown root:wheel /Library/LaunchDaemons/com.itcenteral.location.plist; chmod 644 /Library/LaunchDaemons/com.itcenteral.location.plist
launchctl bootout system/com.itcenteral.location 2>/dev/null || true
launchctl bootstrap system /Library/LaunchDaemons/com.itcenteral.location.plist
if ! command -v CoreLocationCLI >/dev/null 2>&1; then echo 'Installed. macOS has no built-in location command: install CoreLocationCLI (brew install corelocationcli) so fixes can be read; until then the Mac only reports that it is online.'; else echo 'Location reporter installed.'; fi
"""


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def build(os_family: str, server: str, token: str) -> str:
    """Installer script text for the OS. Raises ValueError for bad input or mobile platforms."""
    server, token = check(server, token)
    sub = lambda t, **kw: _fill(t, SERVER=server, TOKEN=token, **kw)  # noqa: E731
    if os_family == "windows":
        return sub(WIN_INSTALL, PAYLOAD=_b64(sub(WIN_REPORTER)))
    if os_family == "linux":
        return sub(LINUX_INSTALL, PAYLOAD=_b64(sub(UNIX_REPORTER, LOCK="loginctl lock-sessions >/dev/null 2>&1")))
    if os_family == "macos":
        return sub(MAC_INSTALL, PAYLOAD=_b64(sub(UNIX_REPORTER, LOCK="pmset displaysleepnow >/dev/null 2>&1")))
    raise ValueError("Phones and tablets cannot run a background script; use the tracking page or your MDM")


def _fill(text: str, **kw) -> str:
    for k, v in kw.items():
        text = text.replace(f"@{k}@", v)
    return text
