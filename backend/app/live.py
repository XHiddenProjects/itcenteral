"""Live network watching.

`tick()` runs from the scheduler. When enabled it re-probes the configured (or auto-detected) ranges, records new hosts
(the Network page then offers to install the agent on them) and keeps the online/offline state of devices that have no agent.
Devices with an agent are judged by their heartbeat instead (see agent.tick). Changes are published through `hooks.emit`.
"""
import ipaddress
import logging
import threading
import time

from . import db, hooks, names, network

logger = logging.getLogger("itcenteral.live")

DEFAULTS = {"enabled": False, "interval_s": 120, "ranges": []}
_lock = threading.Lock()
_last = 0.0
_miss: dict[str, int] = {}
_status = {"last_run": None, "ranges": [], "found": 0, "error": ""}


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


def adopt(asset: dict, os_family: str, name: str | None = None) -> int:
    """Turn a discovered host into a device record (or return the existing one with that address). The device becomes managed once
    the agent is installed on it and enrols; installing the agent is the user's next step."""
    ex = db.one("SELECT id FROM devices WHERE address=?", (asset["address"],))
    if ex:
        db.sync_assets()
        return ex["id"]
    did = db.insert("devices", name=names.short_name(name or asset.get("hostname") or "") or asset["address"], address=asset["address"],
                    os_family=os_family, protocol="agent", created=time.time(), managed_by="discovery")
    db.sync_assets()
    d = db.one("SELECT name FROM devices WHERE id=?", (did,))
    hooks.emit("device.created", {"device_id": did, "name": d["name"], "address": asset["address"], "via": "discovery"})
    return did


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
                found_all += network.discover(r)
                scanned.append(r)
            except Exception as e:  # noqa: BLE001 - one bad range must not stop the others
                logger.warning("live discovery of %s failed: %r", r, e)
        ops.store_assets(found_all)
        _refresh_status({h["address"] for h in found_all}, scanned)
        _status.update({"last_run": time.time(), "ranges": scanned, "found": len(found_all), "error": ""})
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
    for d in db.q("SELECT id,name,address,status,os_family FROM devices WHERE os_family NOT IN ('android','ios') AND agent_token_hash IS NULL"):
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
