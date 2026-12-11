"""Server management: uptime / downtime history, database health and housekeeping, and the multi-device terminal.
(Backups live in `backups.py`.)"""
import hashlib
import logging
import os
import platform
import re
import shutil
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from . import actions, config, db, hooks
from .errors import PublicError, UserError
from .version import __version__

logger = logging.getLogger("itcenteral.serverops")
STARTED = time.time()
MAGIC = b"ITCBAK1"
NAME_RE = re.compile(r"^itcenteral-backup-(\d{8}-\d{6})(-os)?\.(zip|itcbak|tar\.gz|tar\.gz\.itcbak|txt)$")

# --------------------------------------------------------------------------- uptime / downtime
HEARTBEAT = "server_heartbeat"


def note_start() -> None:
    """Called once at start-up: a gap since the last heartbeat is recorded as server downtime."""
    last = float(db.get_setting(HEARTBEAT, 0) or 0)
    now = time.time()
    if last and now - last > 120:
        db.insert("uptime_log", kind="server", ref=0, name="ITCenteral server", status="down", ts=last)
    db.insert("uptime_log", kind="server", ref=0, name="ITCenteral server", status="up", ts=now)
    db.set_setting(HEARTBEAT, now)


def heartbeat() -> None:
    db.set_setting(HEARTBEAT, time.time())


def log_status(kind: str, ref: int, name: str, status: str) -> None:
    last = db.one("SELECT status FROM uptime_log WHERE kind=? AND ref=? ORDER BY ts DESC, id DESC LIMIT 1", (kind, ref))
    if not last or last["status"] != status:
        db.insert("uptime_log", kind=kind, ref=ref, name=name, status=status, ts=time.time())


def _on_event(event: str, payload: dict) -> None:
    if event in ("device.online", "device.offline"):
        did = payload.get("device_id") or payload.get("id")
        if did:
            log_status("device", int(did), str(payload.get("name") or did), "up" if event == "device.online" else "down")


def init() -> None:
    hooks.subscribe("serverops", "device.online", _on_event)
    hooks.subscribe("serverops", "device.offline", _on_event)
    note_start()


def forget_orphans() -> int:
    """Delete uptime history of monitors and devices that no longer exist (the server's own row has kind 'server')."""
    n = db.one("SELECT COUNT(*) n FROM uptime_log WHERE (kind='device' AND ref NOT IN (SELECT id FROM devices)) OR (kind='monitor' AND ref NOT IN (SELECT id FROM monitors))")["n"]
    if n:
        db.run("DELETE FROM uptime_log WHERE (kind='device' AND ref NOT IN (SELECT id FROM devices)) OR (kind='monitor' AND ref NOT IN (SELECT id FROM monitors))")
    return n


def uptime_report(days: int = 30) -> dict:
    """Per device, monitor and the server itself: percent up over the window and the recent up/down changes."""
    days = max(1, min(365, days))
    end = time.time()
    start = end - days * 86400
    out = []
    forget_orphans()   # a deleted monitor or device must not linger in the table
    keys = db.q("SELECT DISTINCT kind, ref, name FROM uptime_log WHERE ts>=? OR id IN (SELECT MAX(id) FROM uptime_log GROUP BY kind, ref)", (start,))
    seen = set()
    for k in keys:
        if (k["kind"], k["ref"]) in seen:
            continue
        seen.add((k["kind"], k["ref"]))
        rows = db.q("SELECT status, ts FROM uptime_log WHERE kind=? AND ref=? ORDER BY ts, id", (k["kind"], k["ref"]))
        up = down = 0.0
        # the state at the window start is the last change before it
        state, t = None, start
        for r in rows:
            if r["ts"] <= start:
                state = r["status"]
                continue
            if state is not None:
                if state == "up":
                    up += r["ts"] - t
                else:
                    down += r["ts"] - t
            state, t = r["status"], r["ts"]
        if state is not None:
            if state == "up":
                up += end - t
            else:
                down += end - t
        known = up + down
        events = [{"status": r["status"], "ts": r["ts"]} for r in rows if r["ts"] >= start][-8:]
        name = db.one("SELECT name FROM uptime_log WHERE kind=? AND ref=? ORDER BY id DESC LIMIT 1", (k["kind"], k["ref"]))["name"]
        out.append({"kind": k["kind"], "ref": k["ref"], "name": name, "current": rows[-1]["status"] if rows else "unknown",
                    "since": rows[-1]["ts"] if rows else None, "uptime_pct": round(100 * up / known, 2) if known else None,
                    "down_seconds": int(down), "events": events})
    out.sort(key=lambda r: (r["uptime_pct"] is None, r["uptime_pct"] or 0))
    return {"days": days, "items": out, "server_started": STARTED}


def record_monitor(m: dict, status: str) -> None:
    log_status("monitor", m["id"], m["name"] or m["target"], "up" if status == "up" else "down")


# --------------------------------------------------------------------------- scheduler hook
def tick() -> None:
    heartbeat()
    from . import backups, certs
    backups.tick()
    if certs.due():
        db.set_setting("certs_last_check", time.time())
        certs.check_all()
    if time.time() - float(db.get_setting("maintenance_last", 0) or 0) > 86400:
        db.set_setting("maintenance_last", time.time())
        prune()


# --------------------------------------------------------------------------- health and housekeeping
RETENTION = {"audit": ("audit", "ts", 365), "hook_log": ("hook_log", "ts", 30), "tasks": ("tasks", "created", 90), "uptime_log": ("uptime_log", "ts", 400)}


def prune() -> dict:
    out = {}
    for label, (table, col, days) in RETENTION.items():
        try:
            out[label] = db.run(f"DELETE FROM {table} WHERE {col} < ?", (time.time() - days * 86400,))
        except Exception:  # noqa: BLE001 - table without that column in an old database
            out[label] = 0
    return out


def health() -> dict:
    du = shutil.disk_usage(config.DATA_DIR)
    dbsize = config.DB_PATH.stat().st_size if config.DB_PATH.exists() else 0
    tables = {t["name"]: db.one(f"SELECT COUNT(*) n FROM {t['name']}")["n"]
              for t in db.q("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
    from . import backups
    bk = backups.list_files()
    return {"version": __version__, "python": platform.python_version(), "platform": platform.platform(), "pid": os.getpid(),
            "started": STARTED, "uptime_s": int(time.time() - STARTED), "data_dir": str(config.DATA_DIR),
            "db_bytes": dbsize, "disk_total": du.total, "disk_free": du.free, "tables": tables, "threads": threading.active_count(),
            "backups": len(bk), "last_backup": (db.one("SELECT MAX(finished) m FROM backup_runs WHERE status='ok'") or {}).get("m"), "load": list(os.getloadavg()) if hasattr(os, "getloadavg") else None}


def db_check() -> dict:
    c = db.conn()
    return {"integrity": c.execute("PRAGMA integrity_check").fetchone()[0], "foreign_keys": len(c.execute("PRAGMA foreign_key_check").fetchall())}


def vacuum() -> dict:
    before = config.DB_PATH.stat().st_size
    c = sqlite3.connect(str(config.DB_PATH), isolation_level=None, timeout=60)
    try:
        c.execute("VACUUM")
    finally:
        c.close()
    return {"before": before, "after": config.DB_PATH.stat().st_size}


# --------------------------------------------------------------------------- multi-device terminal
_jobs: dict[str, dict] = {}
_jobs_lock = threading.Lock()
MAX_TARGETS, MAX_PARALLEL = 100, 10
SHELL_OS = ("windows", "linux", "macos")


def start_terminal(command: str, device_ids: list[int], os_family: str, actor: str) -> str:
    command = (command or "").strip()
    if not command or len(command) > 20000:
        raise UserError("Enter a command (up to 20000 characters)")
    if os_family not in SHELL_OS:
        raise UserError("Choose Windows, Linux or macOS")
    if not device_ids or len(device_ids) > MAX_TARGETS:
        raise UserError(f"Choose 1 to {MAX_TARGETS} devices")
    devs = []
    for i in dict.fromkeys(int(x) for x in device_ids):
        d = db.one("SELECT * FROM devices WHERE id=?", (i,))
        if d:
            devs.append(dict(d))
    job_id = hashlib.sha1(os.urandom(16)).hexdigest()[:12]
    job = {"id": job_id, "actor": actor, "os": os_family, "command": command[:2000], "started": time.time(), "finished": None,
           "results": {str(d["id"]): {"name": d["name"], "status": "queued", "output": "", "rc": None} for d in devs}}
    with _jobs_lock:
        for k in [k for k, v in _jobs.items() if v["finished"] and time.time() - v["finished"] > 3600]:
            _jobs.pop(k)
        while len(_jobs) >= 30:
            _jobs.pop(next(iter(_jobs)))
        _jobs[job_id] = job

    def one(d):
        r = job["results"][str(d["id"])]
        if d["os_family"] != os_family:
            r.update(status="skipped", output=f"Skipped: this device runs {d['os_family']}, the command targets {os_family}.")
            return
        r["status"] = "running"
        db.audit(actor, "terminal_run", d["name"], command[:1500])
        try:
            res = actions.run_script(d, command, timeout=300)
            text = (res.out + (("\n" + res.err) if res.err else ""))[-20000:]
            if res.rc:
                h = actions.privilege_hint(d, text) or actions.error_hint(text)
                if h:
                    text += f"\n\nHint: {h}"
            r.update(status="done" if res.rc == 0 else "failed", rc=res.rc, output=text)
        except Exception as e:  # noqa: BLE001
            logger.warning("terminal run on %s failed: %r", d["name"], e)
            r.update(status="failed", output=str(e)[:2000] if isinstance(e, PublicError) else f"Unexpected error ({type(e).__name__}); see the server log")

    def runner():
        with ThreadPoolExecutor(max_workers=MAX_PARALLEL) as ex:
            list(ex.map(one, devs))
        job["finished"] = time.time()
    threading.Thread(target=runner, daemon=True, name="terminal-" + job_id).start()
    return job_id


def terminal_job(job_id: str) -> dict:
    j = _jobs.get(job_id)
    if not j:
        raise UserError("Unknown or expired job")
    return j
