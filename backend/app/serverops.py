"""Server management: uptime / downtime history, backups (local and SFTP, with a retention policy), database health and the
multi-device terminal.

Backups are a zip of a consistent SQLite snapshot (sqlite backup API, safe while the server is running), config.json, the plugin
data folder and, only when asked, the two key files (vault.key decrypts saved passwords, jwt.key signs sessions). A backup that
contains the keys must be sealed with a passphrase (scrypt + Fernet); the passphrase is never stored in readable form.
"""
import base64
import hashlib
import io
import json
import logging
import os
import platform
import re
import shutil
import sqlite3
import tempfile
import threading
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from . import actions, config, db, hooks, security
from .errors import PublicError, UserError
from .version import __version__

logger = logging.getLogger("itcenteral.serverops")
STARTED = time.time()
MAGIC = b"ITCBAK1"
NAME_RE = re.compile(r"^itcenteral-backup-\d{8}-\d{6}\.(zip|itcbak)$")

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


def uptime_report(days: int = 30) -> dict:
    """Per device, monitor and the server itself: percent up over the window and the recent up/down changes."""
    days = max(1, min(365, days))
    end = time.time()
    start = end - days * 86400
    out = []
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


# --------------------------------------------------------------------------- backups
DEFAULTS = {"enabled": False, "interval_hours": 24, "time": "", "local_dir": "", "keep_last": 7, "keep_days": 30,
            "include_keys": False, "passphrase": "", "remote": {"enabled": False, "host": "", "port": 22, "credential_id": None, "path": "", "hostkey": ""},
            "last_run": 0, "last_status": ""}
_lock = threading.Lock()


def policy() -> dict:
    p = json.loads(json.dumps(DEFAULTS))
    saved = db.get_setting("backup_policy", {}) or {}
    for k, v in saved.items():
        if k == "remote" and isinstance(v, dict):
            p["remote"].update(v)
        elif k in p:
            p[k] = v
    return p


def public_policy() -> dict:
    p = policy()
    p["passphrase_set"] = bool(p.pop("passphrase"))
    p["effective_dir"] = str(local_dir(p))
    return p


def local_dir(p: dict | None = None) -> Path:
    p = p or policy()
    d = Path(p["local_dir"]) if p["local_dir"] else config.DATA_DIR / "backups"
    return d


def save_policy(body: dict) -> dict:
    p = policy()
    p["enabled"] = bool(body.get("enabled"))
    iv = int(body.get("interval_hours") or 24)
    if not 1 <= iv <= 24 * 90:
        raise UserError("Back up every 1 hour to 90 days")
    p["interval_hours"] = iv
    t = str(body.get("time") or "")
    if t and not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", t):
        raise UserError("Time of day must look like 02:30")
    p["time"] = t
    ld = str(body.get("local_dir") or "").strip()
    if ld:
        pth = Path(ld)
        if not pth.is_absolute() or ".." in pth.parts:
            raise UserError("Use a full folder path without '..'")
        try:
            pth.mkdir(parents=True, exist_ok=True)
        except OSError as e:
            raise UserError(f"Cannot use that folder: {e.strerror or e}")
    p["local_dir"] = ld
    kl, kd = int(body.get("keep_last") or 0), int(body.get("keep_days") or 0)
    if not (0 <= kl <= 1000 and 0 <= kd <= 3650) or (kl == 0 and kd == 0):
        raise UserError("Keep at least the last N backups or backups newer than N days (both may be set)")
    p["keep_last"], p["keep_days"] = kl, kd
    p["include_keys"] = bool(body.get("include_keys"))
    pw = body.get("passphrase")
    if isinstance(pw, str) and pw:
        if len(pw) < 8:
            raise UserError("The passphrase needs at least 8 characters")
        p["passphrase"] = security.seal({"p": pw}).decode()
    elif body.get("clear_passphrase"):
        p["passphrase"] = ""
    if p["include_keys"] and not p["passphrase"]:
        raise UserError("A backup that includes the encryption keys must be protected with a passphrase")
    r = body.get("remote") or {}
    rem = p["remote"]
    rem["enabled"] = bool(r.get("enabled"))
    if rem["enabled"]:
        host = str(r.get("host") or "").strip()
        path = str(r.get("path") or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9.\-:]{1,253}", host):
            raise UserError("Enter the host name or address of the SFTP server")
        if not path.startswith("/") or ".." in path.split("/"):
            raise UserError("The remote folder must be a full path such as /backups/itcenteral")
        if not r.get("credential_id") or not db.one("SELECT 1 FROM credentials WHERE id=?", (int(r["credential_id"]),)):
            raise UserError("Choose a saved credential for the SFTP server")
        if (rem["host"], int(r.get("port") or 22)) != (host, rem["port"]):
            rem["hostkey"] = ""  # a different server: trust it again on first use
        rem.update(host=host, port=int(r.get("port") or 22), path=path.rstrip("/") or "/", credential_id=int(r["credential_id"]))
    db.set_setting("backup_policy", p)
    return public_policy()


def _kdf(passphrase: str, salt: bytes) -> bytes:
    return base64.urlsafe_b64encode(Scrypt(salt=salt, length=32, n=2 ** 15, r=8, p=1).derive(passphrase.encode()))


def _passphrase(p: dict) -> str:
    return security.unseal(p["passphrase"].encode())["p"] if p["passphrase"] else ""


def build(p: dict | None = None) -> tuple[bytes, str]:
    """Return (bytes, extension)."""
    p = p or policy()
    buf = io.BytesIO()
    with tempfile.TemporaryDirectory() as tmp:
        snap = Path(tmp) / "itcenteral.db"
        src = sqlite3.connect(str(config.DB_PATH))
        dst = sqlite3.connect(str(snap))
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            z.write(snap, "itcenteral.db")
            if config.CONFIG_FILE.exists():
                z.write(config.CONFIG_FILE, "config.json")
            if p["include_keys"]:
                for k in ("vault.key", "jwt.key"):
                    f = config.DATA_DIR / k
                    if f.exists():
                        z.write(f, k)
            pd = config.PLUGIN_DIR
            if pd.exists():
                for f in pd.rglob("*"):
                    if f.is_file() and f.stat().st_size < 50 * 1024 * 1024:
                        z.write(f, "plugins/" + f.relative_to(pd).as_posix())
            z.writestr("MANIFEST.json", json.dumps({"version": __version__, "created": time.time(), "keys": p["include_keys"]}))
    data = buf.getvalue()
    pw = _passphrase(p)
    if pw:
        salt = os.urandom(16)
        return MAGIC + salt + Fernet(_kdf(pw, salt)).encrypt(data), "itcbak"
    return data, "zip"


def _open_sftp(rem: dict):
    import paramiko
    cred = security.get_credential(rem["credential_id"])
    if not cred:
        raise UserError("The credential for the SFTP server no longer exists")
    t = paramiko.Transport((rem["host"], rem["port"]))
    t.banner_timeout = 15
    t.start_client(timeout=15)
    fp = hashlib.sha256(t.get_remote_server_key().asbytes()).hexdigest()
    if rem["hostkey"] and rem["hostkey"] != fp:
        t.close()
        raise UserError("The SFTP server's host key changed since it was first trusted. Re-save the remote destination to trust it again.")
    if not rem["hostkey"]:
        p = policy()
        p["remote"]["hostkey"] = fp
        db.set_setting("backup_policy", p)
        rem["hostkey"] = fp
    if cred["kind"] == "ssh_key":
        import io as _io
        pkey = None
        for cls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
            try:
                pkey = cls.from_private_key(_io.StringIO(cred["private_key"]), password=cred.get("passphrase") or None)
                break
            except Exception:  # noqa: BLE001
                continue
        if not pkey:
            t.close()
            raise UserError("Could not load the SSH key for the SFTP server")
        t.auth_publickey(cred["username"], pkey)
    else:
        t.auth_password(cred["username"], cred.get("password", ""))
    return t, paramiko.SFTPClient.from_transport(t)


def _mkdirs(sftp, path: str) -> None:
    cur = ""
    for part in [x for x in path.split("/") if x]:
        cur += "/" + part
        try:
            sftp.stat(cur)
        except IOError:
            sftp.mkdir(cur)


def _expire(names_times: list[tuple[str, float]], p: dict) -> list[str]:
    """Names to delete: not among the newest `keep_last` and (when keep_days is set) older than `keep_days`.
    A backup is kept when either rule keeps it; with only one rule set, that rule decides."""
    ordered = sorted(names_times, key=lambda x: x[1], reverse=True)
    cutoff = time.time() - p["keep_days"] * 86400 if p["keep_days"] else None
    drop = []
    for i, (n, ts) in enumerate(ordered):
        keep_by_count = bool(p["keep_last"]) and i < p["keep_last"]
        keep_by_age = cutoff is not None and ts >= cutoff
        if not (keep_by_count or keep_by_age):
            drop.append(n)
    return drop


def run_backup(actor: str = "schedule") -> dict:
    if not _lock.acquire(blocking=False):
        raise UserError("A backup is already running")
    try:
        p = policy()
        data, ext = build(p)
        name = time.strftime("itcenteral-backup-%Y%m%d-%H%M%S", time.localtime()) + "." + ext
        d = local_dir(p)
        d.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass
        tmp = d / (name + ".part")
        tmp.write_bytes(data)
        os.replace(tmp, d / name)
        removed = []
        for n in _expire([(f.name, f.stat().st_mtime) for f in d.iterdir() if NAME_RE.match(f.name)], p):
            (d / n).unlink(missing_ok=True)
            removed.append(n)
        remote_msg = ""
        if p["remote"]["enabled"]:
            try:
                t, sftp = _open_sftp(p["remote"])
                try:
                    _mkdirs(sftp, p["remote"]["path"])
                    with sftp.open(p["remote"]["path"] + "/" + name + ".part", "wb") as fh:
                        fh.write(data)
                    sftp.rename(p["remote"]["path"] + "/" + name + ".part", p["remote"]["path"] + "/" + name)
                    items = [(a.filename, a.st_mtime) for a in sftp.listdir_attr(p["remote"]["path"]) if NAME_RE.match(a.filename)]
                    for n in _expire(items, p):
                        sftp.remove(p["remote"]["path"] + "/" + n)
                        removed.append("remote:" + n)
                finally:
                    sftp.close()
                    t.close()
                remote_msg = "; copied to the SFTP server"
            except Exception as e:  # noqa: BLE001 - the local copy still exists
                logger.warning("SFTP backup copy failed: %r", e)
                remote_msg = ("; SFTP copy FAILED: the server refused the settings or host key, details are in the server log" if isinstance(e, UserError)
                              else "; SFTP copy FAILED: could not copy, details are in the server log")
        status = f"{name} ({len(data) // 1024} KB){remote_msg}"
        p = policy()
        p["last_run"], p["last_status"] = time.time(), ("failed: " if "FAILED" in remote_msg else "ok: ") + status
        db.set_setting("backup_policy", p)
        db.audit(actor, "backup_run", name, status)
        if "FAILED" in remote_msg:
            hooks.emit("backup.failed", {"error": remote_msg})
        return {"name": name, "size": len(data), "removed": removed, "message": status}
    except Exception as e:
        p = policy()
        logger.warning("backup failed: %r", e)
        p["last_run"], p["last_status"] = time.time(), "failed: details are in the server log"
        db.set_setting("backup_policy", p)
        hooks.emit("backup.failed", {"error": "see the server log"})
        if isinstance(e, PublicError):
            raise
        raise UserError("Backup failed; details are in the server log")
    finally:
        _lock.release()


def list_backups() -> list[dict]:
    d = local_dir()
    if not d.exists():
        return []
    return sorted(({"name": f.name, "size": f.stat().st_size, "ts": f.stat().st_mtime, "sealed": f.suffix == ".itcbak"}
                   for f in d.iterdir() if NAME_RE.match(f.name)), key=lambda x: -x["ts"])


def backup_path(name: str) -> Path:
    """The backup file called `name`. The path is taken from the folder listing (never built from the request) and checked to be inside it."""
    if not NAME_RE.fullmatch(name or ""):
        raise UserError("Not a backup file name")
    base = os.path.realpath(str(local_dir()))
    for f in os.scandir(base) if os.path.isdir(base) else []:
        if f.name == name and f.is_file(follow_symlinks=False):
            full = os.path.realpath(f.path)
            if os.path.dirname(full) == base:
                return Path(full)
    raise UserError("Backup not found")


def verify(name: str, passphrase: str = "") -> dict:
    """Open a backup the way a restore would: decrypt, read the zip and run an SQLite integrity check on the snapshot."""
    raw = backup_path(name).read_bytes()
    if raw.startswith(MAGIC):
        pw = passphrase or _passphrase(policy())
        if not pw:
            raise UserError("This backup is sealed: enter its passphrase")
        try:
            raw = Fernet(_kdf(pw, raw[len(MAGIC):len(MAGIC) + 16])).decrypt(raw[len(MAGIC) + 16:])
        except InvalidToken:
            raise UserError("Wrong passphrase, or the file is damaged")
    try:
        z = zipfile.ZipFile(io.BytesIO(raw))
        bad = z.testzip()
        if bad:
            raise UserError("Damaged file inside the backup: " + bad)
        with tempfile.TemporaryDirectory() as tmp:
            z.extract("itcenteral.db", tmp)
            c = sqlite3.connect(str(Path(tmp) / "itcenteral.db"))
            try:
                res = c.execute("PRAGMA integrity_check").fetchone()[0]
                n_dev = c.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
                n_usr = c.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            finally:
                c.close()
        mf = json.loads(z.read("MANIFEST.json")) if "MANIFEST.json" in z.namelist() else {}
    except (zipfile.BadZipFile, KeyError, sqlite3.DatabaseError) as e:
        logger.info("backup unreadable: %r", e)
        raise UserError("The backup cannot be read: it is damaged or not an ITCenteral backup")
    return {"ok": res == "ok", "integrity": res, "devices": n_dev, "users": n_usr, "files": z.namelist()[:50], "version": mf.get("version"),
            "has_keys": "vault.key" in z.namelist()}


def delete_backup(name: str) -> None:
    backup_path(name).unlink()


def backup_due(now: float | None = None) -> bool:
    p = policy()
    if not p["enabled"]:
        return False
    now = now or time.time()
    last = p["last_run"] or 0
    if p["time"]:
        lt = time.localtime(now)
        hh, mm = int(p["time"][:2]), int(p["time"][3:])
        if (lt.tm_hour, lt.tm_min) < (hh, mm):
            return False
        midnight = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1))
        return last < midnight + hh * 3600 + mm * 60
    return now - last >= p["interval_hours"] * 3600


def tick() -> None:
    heartbeat()
    if backup_due():
        try:
            run_backup("schedule")
        except Exception:  # noqa: BLE001 - recorded in last_status
            logger.exception("scheduled backup failed")
    from . import certs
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
    bk = list_backups()
    return {"version": __version__, "python": platform.python_version(), "platform": platform.platform(), "pid": os.getpid(),
            "started": STARTED, "uptime_s": int(time.time() - STARTED), "data_dir": str(config.DATA_DIR),
            "db_bytes": dbsize, "disk_total": du.total, "disk_free": du.free, "tables": tables, "threads": threading.active_count(),
            "backups": len(bk), "last_backup": bk[0]["ts"] if bk else None, "load": list(os.getloadavg()) if hasattr(os, "getloadavg") else None}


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
