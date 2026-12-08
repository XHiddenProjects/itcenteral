"""Live device updates: background network watching, automatic adoption and self-enrolment.

* `tick()` runs from the scheduler. When enabled it re-probes the configured (or auto-detected) ranges,
  records new hosts, can add them as managed devices straight away, and keeps online/offline state fresh.
* `enroll()` backs the optional enrolment endpoint: a machine calls it once and is added automatically.
* Every change is published through `hooks.emit`, which feeds the live event stream used by the web UI.
"""
import ipaddress
import json
import logging
import threading
import time

from . import db, hooks, names, network

logger = logging.getLogger("itcenteral.live")

DEFAULTS = {"enabled": False, "interval_s": 120, "ranges": [], "auto_add": False, "cred_unix": None, "cred_windows": None}
_lock = threading.Lock()
_last = 0.0
_miss: dict[str, int] = {}
_status = {"last_run": None, "ranges": [], "found": 0, "added": 0, "error": ""}


def config() -> dict:
    c = dict(DEFAULTS)
    c.update(db.get_setting("live_discovery", {}) or {})
    return c


def status() -> dict:
    return dict(_status)


def auto_ranges() -> list[str]:
    """/24 of every private IPv4 address on this machine (the segments it can actually see)."""
    ips = [ip for i in names.local_interfaces() for ip in i["ips"]] + [names.primary_ip()]
    out: list[str] = []
    for ip in ips:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if a.version == 4 and a.is_private and not a.is_loopback and not a.is_link_local:
            net = str(ipaddress.ip_network(f"{ip}/24", strict=False))
            if net not in out:
                out.append(net)
    return out


def _protocol(os_family: str, ports: list[int]) -> str:
    if os_family == "windows":
        return "winrm-https" if 5986 in ports or 5985 not in ports else "winrm"
    return "ssh"


def adopt(asset: dict, os_family: str, credential_id: int | None, name: str | None = None, managed_by: str = "manual", pre: dict | None = None) -> int:
    """Turn a discovered host into a managed device (or return the existing one with that address)."""
    from . import ops
    ex = db.one("SELECT id FROM devices WHERE address=?", (asset["address"],))
    if ex:
        db.sync_assets()
        return ex["id"]
    ports = json.loads(asset.get("ports") or "[]") if isinstance(asset.get("ports"), str) else (asset.get("ports") or [])
    did = db.insert("devices", name=names.short_name(name or asset.get("hostname") or "") or asset["address"], address=asset["address"],
                    os_family=os_family, protocol=_protocol(os_family, ports), credential_id=credential_id, created=time.time(),
                    managed_by=managed_by)
    if pre:  # trust data supplied by the enrolment script, applied before the first scan so it connects cleanly
        db.update("devices", did, **pre)
    db.sync_assets()
    d = db.one("SELECT name FROM devices WHERE id=?", (did,))
    hooks.emit("device.created", {"device_id": did, "name": d["name"], "address": asset["address"], "via": managed_by})
    if credential_id:
        ops.submit("scan:inventory", d["name"], lambda lg: ops.inventory(did, lg), "live-discovery", device_id=did)
    return did


def _cred_for(c: dict, guess: str) -> tuple[str | None, int | None]:
    if guess == "Windows" and c.get("cred_windows"):
        return "windows", c["cred_windows"]
    if guess in ("Linux/Unix",) and c.get("cred_unix"):
        return "linux", c["cred_unix"]
    if guess == "macOS" and c.get("cred_unix"):
        return "macos", c["cred_unix"]
    return None, None


def tick(force: bool = False) -> None:
    global _last
    c = config()
    if not (c["enabled"] or force):
        return
    if not force and time.time() - _last < max(30, int(c["interval_s"])):
        return
    if not _lock.acquire(blocking=False):
        return
    try:
        from . import ops
        _last = time.time()
        ranges = c["ranges"] or auto_ranges()
        found_all: list[dict] = []
        scanned: list[str] = []
        for r in ranges:
            try:
                found_all += network.discover(r, timeout=0.8)
                scanned.append(r)
            except Exception as e:  # noqa: BLE001 - one bad range must not stop the others
                logger.warning("live discovery of %s failed: %r", r, e)
        new = ops.store_assets(found_all)
        added = 0
        if c["auto_add"]:
            for h in new:
                fam, cid = _cred_for(c, h.get("os_guess", ""))
                if fam and cid and db.one("SELECT 1 FROM credentials WHERE id=?", (cid,)):
                    asset = db.one("SELECT * FROM net_assets WHERE address=?", (h["address"],))
                    adopt(asset, fam, cid, managed_by="auto")
                    added += 1
        _refresh_status({h["address"] for h in found_all}, scanned)
        _status.update({"last_run": time.time(), "ranges": scanned, "found": len(found_all), "added": added, "error": ""})
    except Exception as e:  # noqa: BLE001
        logger.exception("live discovery tick failed")
        _status["error"] = type(e).__name__
    finally:
        _lock.release()


def _in_ranges(ip: str, ranges: list[str]) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in ipaddress.ip_network(r, strict=False) for r in ranges)


def _refresh_status(seen: set[str], ranges: list[str]) -> None:
    """Reachable devices go online at once; a device in a scanned range must miss 3 passes to be marked offline."""
    now = time.time()
    for d in db.q("SELECT id,name,address,status,os_family FROM devices WHERE os_family NOT IN ('android','ios')"):
        if d["address"] in seen:
            _miss.pop(d["address"], None)
            if d["status"] != "online":
                db.update("devices", d["id"], status="online", last_seen=now)
                hooks.emit("device.online", {"device_id": d["id"], "name": d["name"]})
        elif _in_ranges(d["address"], ranges):
            _miss[d["address"]] = _miss.get(d["address"], 0) + 1
            if _miss[d["address"]] >= 3 and d["status"] == "online":
                db.update("devices", d["id"], status="offline")
                hooks.emit("device.offline", {"device_id": d["id"], "name": d["name"]})


def enroll(ip: str, name: str, os_family: str, tls_sha256: str | None = None, winrm_port: int | None = None) -> dict:
    """Self-enrolment: add the calling machine (address = where the request came from).
    Re-running it on a known machine refreshes what the server trusts: the SSH host key is forgotten (re-pinned on the next
    connect) and, for Windows, the WinRM certificate fingerprint reported by the script replaces any older one."""
    cfg = config()
    ex = db.one("SELECT id,protocol FROM devices WHERE address=?", (ip,))
    fix: dict = {}
    if os_family == "windows" and tls_sha256:
        fix = {"tls_pin": tls_sha256, "protocol": "winrm-https", "port": winrm_port if winrm_port and winrm_port != 5986 else None}
    elif os_family != "windows":
        fix = {"host_key": None}
    if ex:
        db.update("devices", ex["id"], status="online", last_seen=time.time(), **fix)
        return {"device_id": ex["id"], "created": False, "trust_refreshed": bool(fix)}
    cid = cfg.get("cred_windows") if os_family == "windows" else cfg.get("cred_unix")
    cid = cid if cid and db.one("SELECT 1 FROM credentials WHERE id=?", (cid,)) else None
    asset = {"address": ip, "hostname": name, "ports": [5986] if fix.get("tls_pin") else []}
    if not db.one("SELECT 1 FROM net_assets WHERE address=?", (ip,)):
        db.insert("net_assets", address=ip, hostname=names.short_name(name), os_guess=os_family, first_seen=time.time(), last_seen=time.time())
    did = adopt(asset, os_family, cid, name=name, managed_by="enrolled", pre=fix if fix.get("tls_pin") else None)
    return {"device_id": did, "created": True, "credential": bool(cid), "trust_refreshed": bool(fix)}
