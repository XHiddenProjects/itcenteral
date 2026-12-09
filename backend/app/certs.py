"""Certificate expiry for every device, and remote renewal.

What is checked (read-only, no credentials needed for the first part):
* the certificates the device presents on its TLS ports: WinRM HTTPS 5986, RDP 3389, LDAPS 636, HTTPS 443 / 8443
* with a working credential, the certificates stored on the device: Windows machine store (LocalMachine\\My) and Let's Encrypt
  certificates on Linux/macOS.
The soonest expiry is kept on the device (`cert_expiry`) so lists can sort by it; the full list is in `cert_info`.

Renewal (admin only):
* Windows: the ITCenteral WinRM certificate is replaced by a fresh self-signed one, the HTTPS listener is moved to it and the
  server pins the new fingerprint. Certificates issued by another authority are reported, never touched.
* Linux/macOS: `certbot renew` when certbot is installed.
"""
import datetime as dt
import json
import logging
import re
import time
from concurrent.futures import ThreadPoolExecutor

from cryptography import x509

from . import actions, connectors, db, hooks, network
from .errors import PublicError, UserError

logger = logging.getLogger("itcenteral.certs")
PORTS = {5986: "WinRM HTTPS", 3389: "Remote Desktop", 636: "LDAPS", 443: "HTTPS", 8443: "HTTPS (8443)"}
DEFAULT_WARN_DAYS = 30
_NAME = "ITCenteral WinRM"


def warn_days() -> int:
    try:
        return max(1, min(365, int(db.get_setting("cert_warn_days", DEFAULT_WARN_DAYS))))
    except (TypeError, ValueError):
        return DEFAULT_WARN_DAYS


def _days(ts: float) -> int:
    return int((ts - time.time()) // 86400)


def _entry(source: str, label: str, subject: str, not_after: float, **extra) -> dict:
    return {"source": source, "label": label, "subject": subject[:200], "not_after": not_after, "days_left": _days(not_after), **extra}


def parse_der(der: bytes) -> tuple[str, float, str]:
    c = x509.load_der_x509_certificate(der)
    after = c.not_valid_after_utc if hasattr(c, "not_valid_after_utc") else c.not_valid_after.replace(tzinfo=dt.timezone.utc)
    return c.subject.rfc4514_string() or c.issuer.rfc4514_string(), after.timestamp(), c.issuer.rfc4514_string()


def probe(address: str) -> list[dict]:
    """Certificates presented on the usual TLS ports."""
    out = []
    try:
        open_ports = network._open_ports(address, list(PORTS), 1.0)
    except Exception:  # noqa: BLE001
        return out
    for port in open_ports:
        try:
            subject, after, issuer = parse_der(network.fetch_peer_cert(address, port, 5.0))
            out.append(_entry("port", f"{PORTS[port]} (:{port})", subject, after, issuer=issuer[:200], port=port))
        except Exception:  # noqa: BLE001 - a port that is open but not TLS
            continue
    return out


WIN_STORE = ("Get-ChildItem Cert:\\LocalMachine\\My | Where-Object { $_.NotAfter -gt (Get-Date).AddYears(-5) } | "
             "ForEach-Object { [pscustomobject]@{s=$_.Subject; i=$_.Issuer; f=$_.FriendlyName; t=$_.Thumbprint; "
             "e=([DateTimeOffset]$_.NotAfter).ToUnixTimeSeconds()} } | ConvertTo-Json -Compress")
NIX_STORE = ("for f in /etc/letsencrypt/live/*/cert.pem; do [ -r \"$f\" ] && echo \"$f|$(openssl x509 -enddate -noout -in \"$f\" 2>/dev/null)\"; done; true")


def _store(device: dict) -> list[dict]:
    r = actions.run_script(device, WIN_STORE if device["os_family"] == "windows" else NIX_STORE, timeout=60)
    if r.rc or not r.out.strip():
        return []
    out = []
    if device["os_family"] == "windows":
        try:
            rows = json.loads(r.out.strip())
        except ValueError:
            return []
        for x in rows if isinstance(rows, list) else [rows]:
            out.append(_entry("store", x.get("f") or "Machine certificate", x.get("s") or "", float(x["e"]),
                              issuer=(x.get("i") or "")[:200], thumbprint=x.get("t"),
                              renewable=(x.get("f") == _NAME)))
    else:
        for line in r.out.splitlines():
            m = re.match(r"(.+)\|notAfter=(.+)$", line.strip())
            if m:
                try:
                    ts = dt.datetime.strptime(re.sub(r"\s+", " ", m.group(2).replace(" GMT", "")), "%b %d %H:%M:%S %Y").replace(tzinfo=dt.timezone.utc).timestamp()
                except ValueError:
                    continue
                out.append(_entry("store", "Let's Encrypt", m.group(1), ts, renewable=True))
    return out


def check_device(device: dict, remote: bool = True) -> dict:
    """Read a device's certificates and store the soonest expiry."""
    certs = probe(device["address"])
    err = ""
    if remote and device.get("credential_id") and device.get("status") != "offline":
        try:
            certs += _store(device)
        except Exception as e:  # noqa: BLE001 - the port probe still counts
            logger.info("certificate store read of %s failed: %r", device.get("name"), e)
            err = str(e)[:200] if isinstance(e, PublicError) else "could not read the certificate store (" + type(e).__name__ + ")"
    soonest = min((c["not_after"] for c in certs), default=None)
    db.update("devices", device["id"], cert_expiry=soonest, cert_checked=time.time(), cert_info=json.dumps({"certs": certs, "error": err}))
    if soonest is not None and _days(soonest) <= warn_days() and not device.get("_quiet"):
        prev = device.get("cert_expiry")
        if prev is None or _days(prev) > warn_days():  # only when it newly became a problem
            hooks.emit("cert.expiring", {"device_id": device["id"], "name": device["name"], "days_left": _days(soonest)})
    return {"certs": certs, "error": err, "expiry": soonest}


def check_all(log=None) -> int:
    devs = [d for d in db.q("SELECT * FROM devices") if d["os_family"] in ("windows", "linux", "macos")]

    def one(d):
        try:
            check_device(d)
        except Exception as e:  # noqa: BLE001
            logger.warning("certificate check of %s failed: %r", d["name"], e)
        if log:
            log(f"{d['name']}: checked")
    with ThreadPoolExecutor(max_workers=8) as ex:
        list(ex.map(one, devs))
    db.set_setting("certs_last_check", time.time())
    return len(devs)


def due() -> bool:
    return time.time() - float(db.get_setting("certs_last_check", 0) or 0) > 12 * 3600


def summary() -> list[dict]:
    wd = warn_days()
    rows = []
    for d in db.q("SELECT id,name,address,os_family,status,cert_expiry,cert_checked,cert_info FROM devices ORDER BY cert_expiry IS NULL, cert_expiry"):
        info = json.loads(d.pop("cert_info") or "{}")
        d["certs"] = info.get("certs", [])
        d["error"] = info.get("error", "")
        d["days_left"] = _days(d["cert_expiry"]) if d["cert_expiry"] else None
        d["state"] = ("unknown" if d["days_left"] is None else "expired" if d["days_left"] < 0 else "soon" if d["days_left"] <= wd else "ok")
        rows.append(d)
    return rows


# --------------------------------------------------------------------------- renewal
WIN_RENEW = r"""$ErrorActionPreference='Stop'
$new = "$env:TEMP\itc-renew.ps1"
@'
Start-Sleep -Seconds 3
$dns = @($env:COMPUTERNAME, 'localhost'); try { $dns += [System.Net.Dns]::GetHostEntry('').HostName } catch {}
$c = New-SelfSignedCertificate -DnsName ($dns | Select-Object -Unique) -CertStoreLocation Cert:\LocalMachine\My -FriendlyName 'ITCenteral WinRM' -NotAfter (Get-Date).AddYears(2)
Get-ChildItem WSMan:\localhost\Listener | Where-Object { $_.Keys -contains 'Transport=HTTPS' } | Remove-Item -Recurse -Force
New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbPrint $c.Thumbprint -Force | Out-Null
Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.FriendlyName -eq 'ITCenteral WinRM' -and $_.Thumbprint -ne $c.Thumbprint } | Remove-Item -Force
Restart-Service WinRM
'@ | Set-Content -Path $new -Encoding UTF8
# the listener is swapped by a one-off task so this session is not cut off in the middle of the change
$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$new`""
Register-ScheduledTask -TaskName 'ITCenteral cert renew' -Action $a -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
Start-ScheduledTask -TaskName 'ITCenteral cert renew'
'Renewal started'
"""
NIX_RENEW = "if command -v certbot >/dev/null 2>&1; then certbot renew --quiet && echo 'certbot renew finished'; else echo 'certbot is not installed on this device'; exit 3; fi"


def renew(device: dict) -> dict:
    if device["os_family"] == "windows":
        if not device["protocol"].startswith("winrm"):
            raise UserError("Windows devices must use winrm or winrm-https")
        r = actions.run_script(device, WIN_RENEW, timeout=120)
        if r.rc:
            raise UserError("Renewal failed: " + (actions.error_hint(r.err + r.out) or (r.err or r.out)[:300]))
        # the old fingerprint is no longer valid: forget it and trust the new certificate on the next connection
        db.update("devices", device["id"], tls_pin=None)
        time.sleep(12)
        fresh = dict(db.one("SELECT * FROM devices WHERE id=?", (device["id"],)))
        try:
            connectors._pin_winrm_cert(fresh, fresh["address"], fresh.get("port") if fresh["protocol"] == "winrm-https" and fresh.get("port") else 5986)
        except Exception as e:  # noqa: BLE001
            logger.info("re-pin after renewal pending for %s: %r", device["name"], e)
        msg = "A new WinRM certificate was created and the connection re-trusted."
    else:
        r = actions.run_script(device, NIX_RENEW, timeout=300)
        if r.rc:
            raise UserError("Renewal failed: " + (r.out + r.err).strip()[:300])
        msg = r.out.strip() or "Renewed."
    fresh = dict(db.one("SELECT * FROM devices WHERE id=?", (device["id"],)))
    fresh["_quiet"] = True
    res = check_device(fresh)
    return {"message": msg, "expiry": res["expiry"]}
