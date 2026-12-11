"""One-time clean-up when upgrading to 1.0.0 (the move from agentless SSH/WinRM to the agent).

* `server()` runs once at start-up: removes WinRM credentials, pinned host keys / WinRM certificate fingerprints, the old self-enrolment
  token and discovery credentials, drops the unused device columns and deletes orphaned history.
* `DEVICE_WINDOWS` / `DEVICE_UNIX` run once on each device the first time its agent connects: they remove what the old enrolment
  script created (WinRM HTTPS listener and its self-signed certificate, firewall rules, the renewal task, the weakened
  LocalAccountTokenFilterPolicy). WinRM itself is left enabled, because other tools may use it.
Both are guarded by flags, so later updates never repeat them."""
import json
import logging

from . import db

logger = logging.getLogger("itcenteral.cleanup")
FLAG = "cleanup_1_0_0"
LEGACY_COLUMNS = ("host_key", "tls_pin", "credential_id", "port", "allow_insecure_tls", "use_sudo")

DEVICE_WINDOWS = r"""$ErrorActionPreference = 'SilentlyContinue'
$done = @()
foreach ($n in 'ITCenteral WinRM HTTPS', 'ITCenteral WinRM HTTP') { if (Get-NetFirewallRule -DisplayName $n) { Remove-NetFirewallRule -DisplayName $n; $done += "firewall rule $n" } }
$certs = @(Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.FriendlyName -eq 'ITCenteral WinRM' })
if ($certs) {
  Get-ChildItem WSMan:\localhost\Listener | Where-Object { $_.Keys -contains 'Transport=HTTPS' } | ForEach-Object {
    $th = (Get-ChildItem $_.PSPath | Where-Object Name -eq 'CertificateThumbprint').Value
    if ($certs.Thumbprint -contains $th) { Remove-Item $_.PSPath -Recurse -Force; $done += 'WinRM HTTPS listener' } }
  $certs | Remove-Item -Force; $done += "$($certs.Count) self-signed certificate(s)"
}
if (Get-ScheduledTask -TaskName 'ITCenteral cert renew') { Unregister-ScheduledTask -TaskName 'ITCenteral cert renew' -Confirm:$false; $done += 'certificate renewal task' }
Remove-Item "$env:TEMP\itc-renew.ps1" -Force
$k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
if ($null -ne (Get-ItemProperty $k -Name LocalAccountTokenFilterPolicy).LocalAccountTokenFilterPolicy) { Remove-ItemProperty $k -Name LocalAccountTokenFilterPolicy; $done += 'LocalAccountTokenFilterPolicy' }
if ($done) { 'Removed: ' + ($done -join ', ') } else { 'Nothing to clean up.' }
'WinRM itself was left as it was; run Disable-PSRemoting -Force if nothing else uses it.'
"""

DEVICE_UNIX = r"""n=0
for f in /tmp/od_*; do [ -e "$f" ] && rm -rf "$f" && n=$((n+1)); done
echo "Removed $n leftover deployment file(s) from /tmp. Nothing else from the old SSH setup is stored on this device."
"""


def device_script(os_family: str) -> str:
    return DEVICE_WINDOWS if os_family == "windows" else DEVICE_UNIX


def server() -> dict:
    """Idempotent and guarded: runs its body once per database."""
    if db.get_setting(FLAG):
        return {"skipped": True}
    done: dict[str, int] = {}
    done["winrm_credentials"] = len(db.q("SELECT id FROM credentials WHERE kind='winrm'"))
    db.run("DELETE FROM credentials WHERE kind='winrm'")
    for key in ("enroll_token_hash",):
        if db.one("SELECT 1 FROM settings WHERE key=?", (key,)):
            db.run("DELETE FROM settings WHERE key=?", (key,))
            done[key] = 1
    live = db.get_setting("live_discovery")
    if isinstance(live, dict):
        db.set_setting("live_discovery", {k: v for k, v in live.items() if k in ("enabled", "interval_s", "ranges")})
    have = {r["name"] for r in db.q("PRAGMA table_info(devices)")}
    for col in LEGACY_COLUMNS:
        if col in have:
            try:
                db.run(f"ALTER TABLE devices DROP COLUMN {col}")
                done["column_" + col] = 1
            except Exception as e:  # noqa: BLE001 - old SQLite: keep the column, it is simply unused
                logger.info("could not drop devices.%s: %r", col, e)
    pol = db.get_setting("backup_policy")
    if pol is not None:   # the old application-data-only backup policy: backups are now plans (full server / volumes / files)
        rem = (pol.get("remote") or {}) if isinstance(pol, dict) else {}
        if rem.get("host") and not db.get_setting("backup_storage"):
            db.set_setting("backup_storage", {"passphrase": pol.get("passphrase", ""), "remote": {k: rem.get(k) for k in ("host", "port", "credential_id", "path", "hostkey")}})
        db.run("DELETE FROM settings WHERE key='backup_policy'")
        done["old_backup_policy"] = 1
    import shutil
    from . import config
    for stale in ("restore-pending", "backup-staging"):
        shutil.rmtree(config.DATA_DIR / stale, ignore_errors=True)
    db.run("UPDATE devices SET protocol='agent' WHERE protocol IN ('ssh','winrm','winrm-https')")
    done["orphan_uptime"] = _orphan_uptime()
    db.run("UPDATE devices SET cleanup_done=0 WHERE agent_token_hash IS NOT NULL AND cleanup_done IS NULL")
    db.set_setting(FLAG, True)
    logger.info("1.0.0 clean-up done: %s", json.dumps(done))
    db.audit("system", "cleanup_1_0_0", "server", json.dumps(done))
    return done


def _orphan_uptime() -> int:
    n = db.one("SELECT COUNT(*) n FROM uptime_log WHERE (kind='device' AND ref NOT IN (SELECT id FROM devices)) OR (kind='monitor' AND ref NOT IN (SELECT id FROM monitors))")["n"]
    db.run("DELETE FROM uptime_log WHERE (kind='device' AND ref NOT IN (SELECT id FROM devices)) OR (kind='monitor' AND ref NOT IN (SELECT id FROM monitors))")
    return n
