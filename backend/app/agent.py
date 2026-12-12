"""The ITCenteral agent: enrolment, job queue and installer generation.

Every managed computer runs a small agent that polls this server over HTTPS (outbound only, nothing listens on the device),
receives the jobs an administrator or the scheduler queued, runs them as root / SYSTEM and posts the output back.
The wire format is plain `key=value` text so the Linux/macOS agent needs nothing but sh, curl and base64.

    POST /api/agent/enroll        key=value status + token=<enrolment key>  ->  token=<agent token>, device=<id>
    POST /api/agent/poll?wait=20  key=value status                          ->  204, or job headers + `---` + base64 script
    POST /api/agent/result/<id>   body = stdout [+ "\\n-----ITC-STDERR-----\\n" + stderr], ?rc=<exit code>
    PUT  /api/agent/upload/<job>/<name>  streamed file (backups)
    GET  /api/agent/update/<os>   the current agent script
"""
import base64
import hashlib
import json
import logging
import re
import secrets
import time
from pathlib import Path

from . import config, db, hooks, names
from .errors import PublicError, UserError
from .version import __version__

logger = logging.getLogger("itcenteral.agent")

FILES = Path(__file__).parent / "agent_files"
STDERR_MARK = "-----ITC-STDERR-----"
POLL_SECONDS = 20
ONLINE_WITHIN = 75            # seconds without a poll before a device counts as offline
PICKUP_WITHIN = 45            # a job nobody picks up within this long fails (interactive calls)
OS_KEYS = ("windows", "linux", "macos")
MOBILE = ("android", "ios")


class AgentError(PublicError):
    """The agent could not run the job (offline, timed out, not installed)."""


class Result:
    def __init__(self, rc: int, out: str, err: str = ""):
        self.rc, self.out, self.err = rc, out, err

    @property
    def ok(self) -> bool:
        return self.rc == 0


# --------------------------------------------------------------------------- enrolment keys
def _keys() -> list[dict]:
    now = time.time()
    return [k for k in (db.get_setting("agent_enroll_keys", []) or []) if k.get("exp", 0) > now]


def new_enroll_key(days: float, label: str, actor: str) -> str:
    """A fresh enrolment key; the installers embed it. Only its hash is stored."""
    tok = "enr_" + secrets.token_urlsafe(24)
    keys = _keys()[-49:]
    keys.append({"h": hashlib.sha256(tok.encode()).hexdigest(), "exp": time.time() + days * 86400, "label": label[:60], "by": actor})
    db.set_setting("agent_enroll_keys", keys)
    return tok


def check_enroll_key(tok: str) -> bool:
    h = hashlib.sha256((tok or "").encode()).hexdigest()
    ok = False
    for k in _keys():
        ok |= secrets.compare_digest(k["h"], h)   # no early exit: constant work per key
    return ok


def revoke_enroll_keys() -> None:
    db.set_setting("agent_enroll_keys", [])


# --------------------------------------------------------------------------- protocol helpers
def parse_kv(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        k, sep, v = line.partition("=")
        if sep and re.fullmatch(r"[a-z_]{1,20}", k):
            out[k] = v.strip()[:300]
    return out


def _clean_mac(m: str) -> str | None:
    m = (m or "").strip().lower().replace("-", ":")
    return m if re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", m) else None


def token_hash(tok: str) -> str:
    return hashlib.sha256(tok.encode()).hexdigest()


def device_for_token(tok: str) -> dict | None:
    if not tok or len(tok) > 100 or not tok.startswith("agt_"):
        return None
    return db.one("SELECT * FROM devices WHERE agent_token_hash=?", (token_hash(tok),))


def touch(d: dict, st: dict, ip: str) -> None:
    """Record a poll: the device is online, and refresh what it reported about itself."""
    now = time.time()
    fields: dict = {"last_seen": now, "agent_seen": now}
    was = d["status"]
    if was != "online":
        fields.update(status="online", last_error=None, last_error_at=None)
    if st.get("agent") and st["agent"] != d.get("agent_version"):
        fields["agent_version"] = st["agent"][:20]
    if ip and ip != d["address"] and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", ip) and not _taken(ip, d["id"]):
        fields["address"] = ip
    mac = _clean_mac(st.get("mac", ""))
    if mac and mac != d.get("mac"):
        fields["mac"] = mac
    db.update("devices", d["id"], **fields)
    if was != "online":
        hooks.emit("device.online", {"device_id": d["id"], "name": d["name"]})


def _taken(ip: str, own: int) -> bool:
    return bool(db.one("SELECT 1 FROM devices WHERE address=? AND id<>?", (ip, own)))


def enroll(st: dict, client_ip: str) -> dict:
    """Create or re-attach the device and issue its agent token (the previous token, if any, stops working)."""
    fam = st.get("os", "")
    if fam not in OS_KEYS:
        raise UserError("Unknown operating system")
    name = names.short_name(st.get("hostname", "")) or client_ip
    uid = re.sub(r"[^0-9A-Za-z\-]", "", st.get("uid", ""))[:64]
    ip = st.get("ip") if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", st.get("ip", "")) else ""
    address = client_ip if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", client_ip or "") and not client_ip.startswith("127.") else (ip or client_ip)
    d = db.one("SELECT * FROM devices WHERE agent_uid=?", (uid,)) if uid else None
    if not d:   # adopt a device that was added or discovered earlier under the same name
        d = db.one("SELECT * FROM devices WHERE lower(name)=lower(?) AND agent_token_hash IS NULL AND os_family=?", (name, fam))
    tok = "agt_" + secrets.token_urlsafe(32)
    now = time.time()
    vals = dict(agent_token_hash=token_hash(tok), agent_uid=uid or None, agent_version=st.get("agent", "")[:20], agent_seen=now,
                last_seen=now, status="online", os_family=fam, protocol="agent", mac=_clean_mac(st.get("mac", "")))
    if d:
        if not _taken(address, d["id"]):
            vals["address"] = address
        db.update("devices", d["id"], **vals)
        did, created = d["id"], False
    else:
        while db.one("SELECT 1 FROM devices WHERE address=?", (address,)):
            address = address + "'"   # same address already used by another machine (NAT): keep rows distinct
        did = db.insert("devices", name=name, address=address, created=now, managed_by="agent", **vals)
        created = True
        hooks.emit("device.created", {"device_id": did, "name": name, "address": address, "via": "agent"})
    db.sync_assets()
    info = {"os_version": st.get("os_version", ""), "arch": st.get("arch", "")}
    row = db.one("SELECT info FROM devices WHERE id=?", (did,))
    try:
        cur = json.loads(row["info"] or "{}")
    except ValueError:
        cur = {}
    cur.update({k: v for k, v in info.items() if v})
    db.update("devices", did, info=json.dumps(cur))
    return {"device": did, "token": tok, "created": created, "name": name}


# --------------------------------------------------------------------------- job queue
def enqueue(device_id: int, kind: str, payload: str = "", timeout: int = 300, actor: str = "system", ttl: int = 0) -> int:
    """Queue a job. ttl = seconds the job may wait for the agent to pick it up (0 = PICKUP_WITHIN)."""
    now = time.time()
    return db.insert("agent_jobs", device_id=device_id, kind=kind, payload=payload, status="queued", created=now,
                     timeout=int(timeout), actor=actor, expires=now + (ttl or PICKUP_WITHIN))


def claim(device_id: int) -> dict | None:
    """Hand the oldest queued job to the agent (atomically, so it runs once)."""
    now = time.time()
    for j in db.q("SELECT * FROM agent_jobs WHERE device_id=? AND status='queued' AND expires>=? ORDER BY id LIMIT 3", (device_id, now)):
        cur = db.conn().execute("UPDATE agent_jobs SET status='sent', started=? WHERE id=? AND status='queued'", (now, j["id"]))
        if cur.rowcount:
            return j
    return None


def finish(job_id: int, device_id: int, rc: int, body: str) -> bool:
    out, _, err = body.partition("\n" + STDERR_MARK + "\n")
    if not _:
        out, _, err = body.partition(STDERR_MARK)
    cur = db.conn().execute("UPDATE agent_jobs SET status=?, finished=?, rc=?, out=?, err=? WHERE id=? AND device_id=? AND status='sent'",
                            ("done" if rc == 0 else "failed", time.time(), rc, out[-400000:], err[-100000:], job_id, device_id))
    # An agent that is posting a result is alive. Without this a job longer than the offline limit made the very next request fail as "offline".
    db.conn().execute("UPDATE devices SET agent_seen=?, status='online' WHERE id=?", (time.time(), device_id))
    return bool(cur.rowcount)


STALL_AFTER = 150             # seconds without a sign of life from an agent that is running a job


def beat(job_id: int, device_id: int, tail: str) -> bool:
    """The agent says it is still running the job and sends the end of the output so far."""
    now = time.time()
    cur = db.conn().execute("UPDATE agent_jobs SET beat=?, tail=? WHERE id=? AND device_id=? AND status='sent'", (now, tail[-6000:], job_id, device_id))
    if cur.rowcount:   # a busy agent is a living agent
        db.conn().execute("UPDATE devices SET agent_seen=?, status='online' WHERE id=?", (now, device_id))
    return bool(cur.rowcount)


def _expire(job_id: int) -> dict:
    db.run("UPDATE agent_jobs SET status='expired', finished=? WHERE id=? AND status IN ('queued','sent')", (time.time(), job_id))
    return db.one("SELECT * FROM agent_jobs WHERE id=?", (job_id,))


def wait_for(job_id: int, timeout: float = 0, on_progress=None) -> dict:
    """Block until the job finishes. A job nobody picks up in time expires. A running job is only given up on when its agent has
    been silent for STALL_AFTER seconds (agents report in every 15 s while they work), so long jobs such as backups are fine."""
    last_tail = None
    while True:
        j = db.one("SELECT * FROM agent_jobs WHERE id=?", (job_id,))
        if not j:
            raise AgentError("The job disappeared")
        if j["status"] in ("done", "failed", "expired"):
            return j
        now = time.time()
        if j["status"] == "queued":
            if now > j["expires"] + 2:
                return _expire(job_id)
        else:
            if j.get("tail") != last_tail and on_progress:
                last_tail = j.get("tail")
                try:
                    on_progress(last_tail or "")
                except Exception:  # noqa: BLE001 - progress is best effort
                    pass
            if j.get("beat"):
                stalled = now - j["beat"] > STALL_AFTER
            else:   # an agent that has not reported in: fall back to the job's own time limit
                stalled = now > (j.get("started") or now) + int(j["timeout"] or 300) + 90
            if stalled:
                return _expire(job_id)
        time.sleep(0.4)


def age(ts: float | None) -> str:
    if not ts:
        return "never"
    s = int(time.time() - ts)
    return f"{s}s ago" if s < 120 else f"{s // 60} min ago" if s < 7200 else f"{s // 3600} h ago" if s < 172800 else f"{s // 86400} days ago"


def online(d: dict) -> bool:
    return bool(d.get("agent_seen")) and time.time() - d["agent_seen"] < ONLINE_WITHIN


def run(device: dict, script: str, timeout: int = 120, actor: str = "system", queue: bool = False, wait: bool = True, progress=None) -> Result:
    """Run a script on a device through its agent. Interactive callers fail fast when the agent is offline;
    queue=True lets the job wait (up to a day) for an offline device, with wait=False returning at once."""
    d = db.one("SELECT * FROM devices WHERE id=?", (device["id"],)) or device
    if not d.get("agent_token_hash"):
        raise AgentError("This device has no agent yet. Download the installer for its operating system from the Agents page and run it on the device.")
    if not queue and not online(d):
        busy = db.one("SELECT id, started, timeout FROM agent_jobs WHERE device_id=? AND status='sent' AND started>? ORDER BY id LIMIT 1", (d["id"], time.time() - 3600))
        if busy and time.time() - (busy["started"] or 0) < int(busy["timeout"] or 300) + 90:   # an older agent is silent while it works
            raise AgentError(f"The agent on {d['name']} is busy with another job (running for {int(time.time() - busy['started'])} s). Try again in a moment.")
        raise AgentError(f"The agent on {d['name']} is offline (last seen {age(d.get('agent_seen'))}). Check that the device is on and can reach this server. After a restart it can take a minute to return; if it does not, see agent.log in the agent's folder or run the installer again.")
    jid = enqueue(d["id"], "script", script, timeout, actor, ttl=86400 if queue else 0)
    if not wait:
        return Result(0, f"queued job {jid}")
    j = wait_for(jid, on_progress=progress)
    if j["status"] == "expired":
        if j["started"]:
            quiet = int(time.time() - (j.get("beat") or j["started"]))
            raise AgentError(f"The agent on {d['name']} went silent while the job was running (nothing heard for {quiet} s). The computer may have restarted or lost its network connection; the job was not finished.")
        busy = db.one("SELECT id, started FROM agent_jobs WHERE device_id=? AND status='sent' ORDER BY id LIMIT 1", (d["id"],))
        if busy:
            raise AgentError(f"The agent on {d['name']} is busy with another job (running for {int(time.time() - (busy['started'] or time.time()))} s). Try again in a moment.")
        raise AgentError(f"The agent on {d['name']} did not pick up the job (last seen {age(d.get('agent_seen'))}). If this computer was restarted, wait a minute; if it stays quiet, see agent.log in the agent's folder (Windows: C:\\ProgramData\\ITCenteral\\agent) or run the installer again.")
    return Result(j["rc"] if j["rc"] is not None else 1, j["out"] or "", j["err"] or "")


def tick() -> None:
    """Scheduler hook: flag silent agents offline, expire stale jobs, trim history."""
    now = time.time()
    for d in db.q("SELECT id,name,status,agent_seen FROM devices WHERE agent_token_hash IS NOT NULL AND status='online' AND agent_seen<?", (now - ONLINE_WITHIN,)):
        db.update("devices", d["id"], status="offline")
        hooks.emit("device.offline", {"device_id": d["id"], "name": d["name"]})
    db.run("UPDATE agent_jobs SET status='expired', finished=? WHERE status='queued' AND expires<?", (now, now))
    db.run("UPDATE agent_jobs SET status='expired', finished=? WHERE status='sent' AND started<?", (now, now - 86400))
    db.run("DELETE FROM agent_jobs WHERE finished IS NOT NULL AND finished<?", (now - 14 * 86400,))


# --------------------------------------------------------------------------- agent files and installers
def agent_source(os_key: str) -> str:
    f = FILES / ("agent.ps1" if os_key == "windows" else "agent.sh")
    return f.read_text("utf-8").replace("__VERSION__", __version__)


def tls_pin() -> dict:
    """Pins for a self-signed server certificate (a certificate from a public CA needs none)."""
    out = {"cert_sha256": "", "spki_b64": "", "self_signed": False}
    if not (config.TLS_CERT and config.TLS_KEY):
        return out
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        cert = x509.load_pem_x509_certificate(Path(config.TLS_CERT).read_bytes())
        out["self_signed"] = cert.issuer == cert.subject
        if out["self_signed"]:
            out["cert_sha256"] = cert.fingerprint(hashes.SHA256()).hex()
            spki = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            out["spki_b64"] = base64.b64encode(hashlib.sha256(spki).digest()).decode()
    except Exception as e:  # noqa: BLE001 - an unreadable certificate just means no pin
        logger.warning("could not read the TLS certificate for pinning: %r", e)
    return out


def _wrap(b: bytes) -> str:
    s = base64.b64encode(b).decode()
    return "\n".join(s[i:i + 76] for i in range(0, len(s), 76))


def _port(server: str) -> int:
    m = re.search(r":(\d+)(?:/|$)", server.split("//", 1)[-1])
    return int(m.group(1)) if m else (443 if server.startswith("https") else 80)


def installer(os_key: str, server: str, enroll_key: str) -> tuple[str, str]:
    """(file name, text) of a self-contained installer for one operating system."""
    if os_key not in OS_KEYS:
        raise UserError("Unknown operating system")
    pin = tls_pin()
    agent = _wrap(agent_source(os_key).encode("utf-8"))
    port = _port(server)
    if os_key == "windows":
        text = _WIN.replace("@SERVER@", server).replace("@ENROLL@", enroll_key).replace("@PIN@", pin["cert_sha256"]) \
            .replace("@PORT@", str(port)).replace("@AGENT@", agent).replace("@VERSION@", __version__)
        return "itcenteral-agent-windows.ps1", text.replace("\n", "\r\n")
    tpl = _MAC if os_key == "macos" else _LINUX
    text = tpl.replace("@SERVER@", server).replace("@ENROLL@", enroll_key).replace("@PIN@", pin["spki_b64"]) \
        .replace("@PORT@", str(port)).replace("@AGENT@", agent).replace("@VERSION@", __version__)
    return ("itcenteral-agent-macos.command" if os_key == "macos" else "itcenteral-agent-linux.sh"), text


_WIN = r'''# ITCenteral agent @VERSION@ - installer for Windows.
# Right-click > "Run with PowerShell" (it asks for administrator rights), or from an elevated prompt:
#   powershell -ExecutionPolicy Bypass -File .\itcenteral-agent-windows.ps1          install or repair
#   powershell -ExecutionPolicy Bypass -File .\itcenteral-agent-windows.ps1 -Uninstall
param([switch]$Uninstall)
$ErrorActionPreference = 'Stop'
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    if ($PSCommandPath) {
        $a = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`""); if ($Uninstall) { $a += '-Uninstall' }
        Start-Process powershell.exe -Verb RunAs -ArgumentList $a -Wait; exit
    }
    Write-Error 'Run this in an elevated (administrator) PowerShell.'; exit 1
}
$Dir = Join-Path $env:ProgramData 'ITCenteral\agent'
$Task = 'ITCenteral Agent'
$Rule = 'ITCenteral agent (outbound)'
if ($Uninstall) {
    Unregister-ScheduledTask -TaskName $Task -Confirm:$false -ErrorAction SilentlyContinue
    Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like '*ITCenteral\agent\agent.ps1*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Remove-NetFirewallRule -DisplayName $Rule -ErrorAction SilentlyContinue
    Remove-Item -Recurse -Force $Dir -ErrorAction SilentlyContinue
    Write-Host 'ITCenteral agent removed.'; exit 0
}
New-Item -ItemType Directory -Force -Path $Dir | Out-Null
$uid = [guid]::NewGuid().ToString()
if (Test-Path "$Dir\agent.json") { try { $old = Get-Content -Raw "$Dir\agent.json" | ConvertFrom-Json; if ($old.uid) { $uid = $old.uid } } catch {} }
Stop-ScheduledTask -TaskName $Task -ErrorAction SilentlyContinue
$b64 = @'
@AGENT@
'@
[IO.File]::WriteAllBytes("$Dir\agent.ps1", (New-Object Text.UTF8Encoding($true)).GetPreamble() + [Convert]::FromBase64String(($b64 -replace '\s', '')))
$cfg = [ordered]@{ server = '@SERVER@'; enroll = '@ENROLL@'; pin = '@PIN@'; uid = $uid }
($cfg | ConvertTo-Json) | Set-Content -Encoding UTF8 "$Dir\agent.json"
& icacls.exe $Dir /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' | Out-Null
# Windows Firewall: allow the agent's outbound connection to the server port
Remove-NetFirewallRule -DisplayName $Rule -ErrorAction SilentlyContinue
New-NetFirewallRule -DisplayName $Rule -Direction Outbound -Action Allow -Protocol TCP -RemotePort @PORT@ -Profile Any | Out-Null
Write-Host 'Enrolling with @SERVER@ ...'
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$Dir\agent.ps1" -Enroll
if ($LASTEXITCODE -ne 0) { Write-Error 'Enrolment failed. Check the server address, the firewall and that this installer has not expired.'; exit 1 }
$act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$Dir\agent.ps1`""
$trg = @((New-ScheduledTaskTrigger -AtStartup), (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1)))
$set = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -RestartCount 99 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName $Task -Action $act -Trigger $trg -Settings $set -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
Start-ScheduledTask -TaskName $Task
Write-Host 'ITCenteral agent @VERSION@ installed and running. It appears in ITCenteral within a minute.'
'''

_UNIX_HEAD = r'''#!/bin/sh
# ITCenteral agent @VERSION@ - installer for @OSNAME@. Run it as root:   sudo sh "$0"
# Uninstall:  sudo sh "$0" --uninstall
if [ "$(id -u)" != 0 ]; then
  command -v sudo >/dev/null 2>&1 && exec sudo sh "$0" "$@"
  echo "Run this installer as root." >&2; exit 1
fi
command -v curl >/dev/null 2>&1 || { echo "curl is required." >&2; exit 1; }
if printf 'QQ==' | base64 -d >/dev/null 2>&1; then B64D="base64 -d"; elif printf 'QQ==' | base64 -D >/dev/null 2>&1; then B64D="base64 -D"; else B64D="openssl base64 -d -A"; fi
'''

_LINUX = _UNIX_HEAD.replace("@OSNAME@", "Linux") + r'''if [ "$1" = "--uninstall" ]; then
  systemctl disable --now itcenteral-agent 2>/dev/null; rm -f /etc/systemd/system/itcenteral-agent.service /etc/cron.d/itcenteral-agent
  pkill -f /opt/itcenteral/agent.sh 2>/dev/null; rm -rf /opt/itcenteral /etc/itcenteral; systemctl daemon-reload 2>/dev/null
  command -v ufw >/dev/null 2>&1 && ufw delete allow out @PORT@/tcp >/dev/null 2>&1
  echo "ITCenteral agent removed."; exit 0
fi
mkdir -p /opt/itcenteral /etc/itcenteral
UID_="$( [ -r /etc/itcenteral/agent.conf ] && . /etc/itcenteral/agent.conf && echo "$ITC_UID" )"
[ -n "$UID_" ] || UID_="$(cat /proc/sys/kernel/random/uuid 2>/dev/null || uuidgen)"
$B64D > /opt/itcenteral/agent.sh <<'ITC_B64'
@AGENT@
ITC_B64
chmod 755 /opt/itcenteral/agent.sh
umask 077
printf 'ITC_SERVER="%s"\nITC_ENROLL="%s"\nITC_PIN="%s"\nITC_UID="%s"\n' "@SERVER@" "@ENROLL@" "@PIN@" "$UID_" > /etc/itcenteral/agent.conf
# firewall: allow the agent's outbound connection to the server port (only where a host firewall is active)
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then ufw allow out @PORT@/tcp >/dev/null 2>&1; fi
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then firewall-cmd --permanent --direct --add-rule ipv4 filter OUTPUT 0 -p tcp --dport @PORT@ -j ACCEPT >/dev/null 2>&1 && firewall-cmd --reload >/dev/null 2>&1; fi
echo "Enrolling with @SERVER@ ..."
sh /opt/itcenteral/agent.sh --enroll || { echo "Enrolment failed. Check the server address and that this installer has not expired." >&2; exit 1; }
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  cat > /etc/systemd/system/itcenteral-agent.service <<'UNIT'
[Unit]
Description=ITCenteral agent
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/bin/sh /opt/itcenteral/agent.sh
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload && systemctl enable --now itcenteral-agent
else
  echo '@reboot root /bin/sh /opt/itcenteral/agent.sh >/dev/null 2>&1' > /etc/cron.d/itcenteral-agent
  nohup /bin/sh /opt/itcenteral/agent.sh >/dev/null 2>&1 &
fi
echo "ITCenteral agent @VERSION@ installed and running."
'''

_MAC = _UNIX_HEAD.replace("@OSNAME@", "macOS") + r'''PLIST=/Library/LaunchDaemons/com.itcenteral.agent.plist
if [ "$1" = "--uninstall" ]; then
  launchctl unload "$PLIST" 2>/dev/null; rm -rf "$PLIST" /usr/local/itcenteral /etc/itcenteral
  echo "ITCenteral agent removed."; exit 0
fi
launchctl unload "$PLIST" 2>/dev/null
mkdir -p /usr/local/itcenteral /etc/itcenteral
UID_="$( [ -r /etc/itcenteral/agent.conf ] && . /etc/itcenteral/agent.conf && echo "$ITC_UID" )"
[ -n "$UID_" ] || UID_="$(uuidgen)"
$B64D > /usr/local/itcenteral/agent.sh <<'ITC_B64'
@AGENT@
ITC_B64
chmod 755 /usr/local/itcenteral/agent.sh
umask 077
printf 'ITC_SERVER="%s"\nITC_ENROLL="%s"\nITC_PIN="%s"\nITC_UID="%s"\n' "@SERVER@" "@ENROLL@" "@PIN@" "$UID_" > /etc/itcenteral/agent.conf
echo "Enrolling with @SERVER@ ..."
sh /usr/local/itcenteral/agent.sh --enroll || { echo "Enrolment failed. Check the server address and that this installer has not expired." >&2; exit 1; }
cat > "$PLIST" <<'PL'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>com.itcenteral.agent</string>
<key>ProgramArguments</key><array><string>/bin/sh</string><string>/usr/local/itcenteral/agent.sh</string></array>
<key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
<key>StandardErrorPath</key><string>/var/log/itcenteral-agent.log</string>
</dict></plist>
PL
chown root:wheel "$PLIST"; chmod 644 "$PLIST"
launchctl load -w "$PLIST"
echo "ITCenteral agent @VERSION@ installed and running."
'''
