"""GPS & anti-theft (first-party plugin).

Location comes only from what a device reports (a phone or laptop opening the tracking page, an MDM/script posting to
/api/pub/gps/report) or from what a technician enters. There is no agent and no IP guessing. "Stolen" mode makes the
device lock itself the next time it reports and keeps its location trail coming; for devices ITCenteral can reach it also
tries to lock the screen immediately. A lock is best-effort: it cannot stop someone who wipes or reinstalls the device.
"""
import importlib.util
import math
import secrets
import time
from pathlib import Path
from urllib.parse import quote

from app import connectors, db, hooks, mobile, security
from app.errors import UserError
from app.plugins import Text

_spec = importlib.util.spec_from_file_location("itcenteral_gps_reporter", Path(__file__).with_name("reporter.py"))
reporter = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(reporter)

KEEP = 500          # fixes kept per device
PREFIX = "gpt_"
LOCK_CMD = {
    "windows": "rundll32.exe user32.dll,LockWorkStation",
    "linux": "loginctl lock-sessions",
    "macos": "pmset displaysleepnow",
}


def _num(v, lo, hi, name):
    try:
        f = float(v)
    except (TypeError, ValueError):
        raise UserError(f"{name} must be a number")
    if not math.isfinite(f) or not lo <= f <= hi:
        raise UserError(f"{name} must be between {lo} and {hi}")
    return f


def _dev(did) -> dict:
    try:
        d = db.one("SELECT id, name, address, os_family FROM devices WHERE id=?", (int(did),))
    except ValueError:
        d = None
    if not d:
        raise UserError("Device not found")
    return d


def _state(did: int) -> dict:
    db.run("INSERT OR IGNORE INTO gps_dev(device_id) VALUES(?)", (did,))
    return db.one("SELECT * FROM gps_dev WHERE device_id=?", (did,))


def _store(did: int, lat, lon, acc, source: str) -> dict:
    ts = time.time()
    db.run("INSERT INTO gps_fix(device_id,lat,lon,acc,source,ts) VALUES(?,?,?,?,?,?)", (did, lat, lon, acc, source, ts))
    db.run("DELETE FROM gps_fix WHERE device_id=? AND id NOT IN (SELECT id FROM gps_fix WHERE device_id=? ORDER BY id DESC LIMIT ?)",
           (did, did, KEEP))
    hooks.emit("gps.location", {"device_id": did, "name": _dev(did)["name"], "lat": lat, "lon": lon, "acc": acc, "source": source})
    return {"lat": lat, "lon": lon, "acc": acc, "source": source, "ts": ts}


def _try_lock(d: dict) -> str:
    cmd = LOCK_CMD.get(d["os_family"])
    if not cmd:
        return "Mobile devices lock themselves the next time they report."
    try:
        full = db.one("SELECT * FROM devices WHERE id=?", (d["id"],))
        r = connectors.connect(full).run(cmd, timeout=20)
        return "Lock command sent." if r.ok else "The device refused the lock command; it will lock when it next reports."
    except Exception:  # noqa: BLE001 - unreachable is the normal case for a stolen device
        return "The device could not be reached; it will lock when it next reports."


def register(api):
    for sql in (
        "CREATE TABLE IF NOT EXISTS gps_dev(device_id INTEGER PRIMARY KEY, token_hash TEXT, stolen INTEGER DEFAULT 0, "
        "stolen_at REAL, message TEXT DEFAULT '', last_seen REAL)",
        "CREATE TABLE IF NOT EXISTS gps_fix(id INTEGER PRIMARY KEY, device_id INTEGER NOT NULL, lat REAL NOT NULL, "
        "lon REAL NOT NULL, acc REAL, source TEXT, ts REAL NOT NULL)",
        "CREATE INDEX IF NOT EXISTS gps_fix_dev ON gps_fix(device_id, id)",
    ):
        db.run(sql)

    def listing(ctx):
        rows = db.q("SELECT d.id, d.name, d.address, d.os_family, g.stolen, g.stolen_at, g.message, g.last_seen, "
                    "(g.token_hash IS NOT NULL) AS has_token FROM devices d LEFT JOIN gps_dev g ON g.device_id=d.id ORDER BY d.name")
        last = {r["device_id"]: r for r in db.q(
            "SELECT f.* FROM gps_fix f JOIN (SELECT device_id, MAX(id) m FROM gps_fix GROUP BY device_id) x ON f.id=x.m")}
        out = []
        for r in rows:
            f = last.get(r["id"])
            out.append({**r, "stolen": bool(r["stolen"]), "has_token": bool(r["has_token"]),
                        "fix": {k: f[k] for k in ("lat", "lon", "acc", "source", "ts")} if f else None})
        return {"devices": out, "now": time.time()}

    def trail(ctx):
        did = _dev(ctx["params"]["id"])["id"]
        rows = db.q("SELECT lat,lon,acc,source,ts FROM gps_fix WHERE device_id=? ORDER BY id DESC LIMIT 100", (did,))
        return {"trail": rows[::-1]}

    def set_location(ctx):
        b = ctx["body"] or {}
        d = _dev(ctx["params"]["id"])
        fix = _store(d["id"], _num(b.get("lat"), -90, 90, "Latitude"), _num(b.get("lon"), -180, 180, "Longitude"), None, "manual")
        db.audit(ctx["user"]["username"], "gps_set", d["name"], "", ctx["ip"])
        return fix

    def issue_token(ctx):
        d = _dev(ctx["params"]["id"])
        tok = PREFIX + secrets.token_urlsafe(24)
        _state(d["id"])
        db.run("UPDATE gps_dev SET token_hash=? WHERE device_id=?", (mobile.hash_token(tok), d["id"]))
        db.audit(ctx["user"]["username"], "gps_token", d["name"], "", ctx["ip"])
        return {"token": tok, "note": "Shown once. Anyone holding it can report a location for this device."}

    def mark(ctx):
        b = ctx["body"] or {}
        d = _dev(ctx["params"]["id"])
        _state(d["id"])
        stolen = bool(b.get("stolen"))
        msg = str(b.get("message") or "")[:200]
        db.run("UPDATE gps_dev SET stolen=?, stolen_at=?, message=? WHERE device_id=?",
               (1 if stolen else 0, time.time() if stolen else None, msg if stolen else "", d["id"]))
        db.audit(ctx["user"]["username"], "gps_stolen" if stolen else "gps_recovered", d["name"], msg, ctx["ip"])
        hooks.emit("gps.stolen" if stolen else "gps.recovered", {"device_id": d["id"], "name": d["name"]})
        return {"ok": True, "stolen": stolen, "lock": _try_lock(d) if stolen else ""}

    def report(ctx):
        from fastapi import HTTPException
        key = "gps:" + ctx["ip"]
        security.throttle_check(key)
        tok = ctx["headers"].get("x-device-token", "")
        row = db.one("SELECT * FROM gps_dev WHERE token_hash=?", (mobile.hash_token(tok),)) if tok.startswith(PREFIX) else None
        if not row:
            security.throttle_fail(key)
            raise HTTPException(401, "Invalid device token")
        b = ctx["body"] or {}
        saved = False
        if b.get("lat") is not None and b.get("lon") is not None:
            acc = b.get("acc")
            _store(row["device_id"], _num(b["lat"], -90, 90, "Latitude"), _num(b["lon"], -180, 180, "Longitude"),
                   _num(acc, 0, 1e7, "Accuracy") if acc is not None else None, "device")
            saved = True
        db.run("UPDATE gps_dev SET last_seen=? WHERE device_id=?", (time.time(), row["device_id"]))
        stolen = bool(row["stolen"])
        return {"ok": True, "stolen": stolen, "lock": stolen, "message": row["message"] if stolen else "",
                "interval": 15 if stolen else 60, "saved": saved}

    def setup_reporter(ctx):
        """Create a fresh token and give the admin ready-to-run install commands; optionally push the reporter to the device now."""
        b = ctx["body"] or {}
        d = _dev(ctx["params"]["id"])
        server = str(b.get("server") or "").strip().rstrip("/")
        tok = PREFIX + secrets.token_urlsafe(24)
        try:
            if d["os_family"] in ("android", "ios"):
                reporter.check(server, tok)
            else:
                script = reporter.build(d["os_family"], server, tok)
        except ValueError as e:
            raise UserError(str(e))
        _state(d["id"])
        db.run("UPDATE gps_dev SET token_hash=? WHERE device_id=?", (mobile.hash_token(tok), d["id"]))
        out = {"token": tok, "tracking_page": f"{server}/plugin-assets/gps/track.html#{tok}", "pushed": False, "output": ""}
        if d["os_family"] not in ("android", "ios"):
            url = f"{server}/api/pub/gps/install?os={d['os_family']}&server={quote(server, safe='')}"
            out["command"] = (f"irm -Headers @{{'X-Device-Token'='{tok}'}} '{url}' | iex" if d["os_family"] == "windows"
                              else f"curl -fsS -H 'X-Device-Token: {tok}' '{url}' | sudo sh")
            if b.get("push"):
                try:
                    full = db.one("SELECT * FROM devices WHERE id=?", (d["id"],))
                    r = connectors.connect(full).run(script, timeout=120, sudo=True)
                    out["pushed"] = r.ok
                    out["output"] = ((r.out or "") + (r.err or "")).strip()[-800:]
                except Exception as e:  # noqa: BLE001
                    out["output"] = "Could not reach the device: " + str(e)[:200]
        db.audit(ctx["user"]["username"], "gps_reporter", d["name"], "pushed" if out["pushed"] else "", ctx["ip"])
        return out

    def install_script(ctx):
        key = "gps:" + ctx["ip"]
        security.throttle_check(key)
        tok = ctx["headers"].get("x-device-token", "")
        row = db.one("SELECT device_id FROM gps_dev WHERE token_hash=?", (mobile.hash_token(tok),)) if tok.startswith(PREFIX) else None
        if not row:
            security.throttle_fail(key)
            from fastapi import HTTPException
            raise HTTPException(401, "Invalid device token")
        q = ctx["query"]
        try:
            return Text(reporter.build(q.get("os", ""), q.get("server", ""), tok))
        except ValueError as e:
            raise UserError(str(e))

    api.route("POST", "devices/{id}/reporter", setup_reporter, "admin")
    api.route("GET", "install", install_script, "public")
    api.route("GET", "devices", listing, "viewer")
    api.route("GET", "devices/{id}/trail", trail, "viewer")
    api.route("POST", "devices/{id}/location", set_location, "technician")
    api.route("POST", "devices/{id}/token", issue_token, "technician")
    api.route("POST", "devices/{id}/stolen", mark, "technician")
    api.route("POST", "report", report, "public")
