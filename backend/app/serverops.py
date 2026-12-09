"""Server management: uptime / downtime history, backups (local and SFTP, with a retention policy), database health and the
multi-device terminal.

Backups are a zip of a consistent SQLite snapshot (sqlite backup API, safe while the server is running), config.json, the plugin
data folder and, only when asked, the two key files (vault.key decrypts saved passwords, jwt.key signs sessions). A backup that
contains the keys must be sealed with a passphrase (scrypt + Fernet); the passphrase is never stored in readable form.
"""
import base64
import hashlib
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

from . import actions, config, db, hooks, osbackup, security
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
            "days": [], "scope": "custom", "local_enabled": True, "os_target": "", "items": ["database", "config", "plugins"], "passphrase": "", "remote": {"enabled": False, "host": "", "port": 22, "credential_id": None, "path": "", "hostkey": ""},
            "last_run": 0, "last_status": ""}
_lock = threading.Lock()


# what a backup can contain (like the volumes/items of Windows Server Backup). "Full server" = all of them.
COMPONENTS = {
    "database": ("Database (devices, users, tickets, documentation, audit log, settings)", "itcenteral.db"),
    "config": ("Server settings (config.json)", "config.json"),
    "system": ("Entire operating system: every volume plus system state, so the machine can be rebuilt (Windows Server Backup image on Windows, full-system archive on Linux and macOS; needs administrator / root)", None),
    "keys": ("Encryption keys (vault.key, jwt.key) - needed to read saved passwords", None),
    "tls": ("HTTPS certificate and private key", "tls"),
    "plugins": ("Plugins and their data", "plugins"),
    "uploads": ("Uploaded installers and deployment packages", "uploads"),
    "lang": ("Custom interface languages", "lang"),
    "logs": ("Server log files", "logs"),
}
SECRET_ITEMS = {"keys", "tls"}


def selected_items(p: dict) -> list[str]:
    return list(COMPONENTS) if p["scope"] == "full" else [i for i in COMPONENTS if i in p["items"]]


def policy() -> dict:
    p = json.loads(json.dumps(DEFAULTS))
    saved = db.get_setting("backup_policy", {}) or {}
    if saved.get("include_keys") and "items" not in saved:  # 0.0.14 policies
        saved["items"] = ["database", "config", "plugins", "keys"]
    for k, v in saved.items():
        if k == "remote" and isinstance(v, dict):
            p["remote"].update(v)
        elif k in p:
            p[k] = v
    return p


def public_policy() -> dict:
    p = policy()
    p["components"] = {k: v[0] for k, v in COMPONENTS.items()}
    p["host"] = osbackup.readiness()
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
    days = sorted({int(d) for d in (body.get("days") or []) if str(d).isdigit() and 0 <= int(d) <= 6})
    p["days"] = days
    p["time"] = t or ("02:00" if days else "")  # days of the week need a start time
    scope = body.get("scope", "custom")
    if scope not in ("full", "custom"):
        raise UserError("Choose a full server backup or a custom one")
    p["scope"] = scope
    items = [i for i in COMPONENTS if i in (body.get("items") or [])]
    if scope == "custom" and not items:
        raise UserError("Choose at least one item to back up")
    p["items"] = items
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
    pw = body.get("passphrase")
    if isinstance(pw, str) and pw:
        if len(pw) < 8:
            raise UserError("The passphrase needs at least 8 characters")
        p["passphrase"] = security.seal({"p": pw}).decode()
    elif body.get("clear_passphrase"):
        p["passphrase"] = ""
    if SECRET_ITEMS & set(selected_items(p)) and not p["passphrase"]:
        raise UserError("A backup that includes the encryption keys or the HTTPS private key must be protected with a passphrase")
    p["local_enabled"] = bool(body.get("local_enabled", True))
    ot = str(body.get("os_target") or "").strip()
    if ot and not osbackup.valid_win_target(ot):
        raise UserError("The image target must be a drive such as E: or a share such as \\\\nas\\backups")
    p["os_target"] = ot
    if "system" in selected_items(p) and osbackup.SYSTEM == "Windows" and not ot:
        raise UserError("Windows Server Backup needs an image target: another drive such as E:, or a network share")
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
    if not p["local_enabled"] and not rem["enabled"]:
        raise UserError("Choose where backups go: this server, an SFTP server, or both")
    db.set_setting("backup_policy", p)
    return public_policy()


def _kdf(passphrase: str, salt: bytes) -> bytes:
    return base64.urlsafe_b64encode(Scrypt(salt=salt, length=32, n=2 ** 15, r=8, p=1).derive(passphrase.encode()))


def _passphrase(p: dict) -> str:
    return security.unseal(p["passphrase"].encode())["p"] if p["passphrase"] else ""


MAGIC2 = b"ITCBAK2"
CHUNK = 4 * 1024 * 1024
MAX_FILE = 4 * 1024 ** 3


def _add_tree(z: zipfile.ZipFile, base: Path, arc: str, skip: tuple = ()) -> int:
    n = 0
    if not base.is_dir():
        return 0
    for root, dirs, files in os.walk(base, followlinks=False):
        dirs[:] = [d for d in dirs if d not in skip]
        for f in files:
            fp = Path(root) / f
            if fp.is_symlink() or not fp.is_file() or fp.stat().st_size > MAX_FILE:
                continue
            z.write(fp, arc + "/" + fp.relative_to(base).as_posix())
            n += 1
    return n


def _seal_file(src: Path, dst: Path, pw: str) -> None:
    """Encrypt in 4 MB pieces (each its own Fernet token) so a large server backup never has to fit in memory."""
    salt = os.urandom(16)
    f = Fernet(_kdf(pw, salt))
    with open(src, "rb") as i, open(dst, "wb") as o:
        o.write(MAGIC2 + salt)
        while chunk := i.read(CHUNK):
            tok = f.encrypt(chunk)
            o.write(len(tok).to_bytes(4, "big") + tok)


def _unseal_file(src: Path, dst: Path, pw: str) -> None:
    with open(src, "rb") as i:
        head = i.read(len(MAGIC2))
        try:
            if head == MAGIC2:
                f = Fernet(_kdf(pw, i.read(16)))
                with open(dst, "wb") as o:
                    while (ln := i.read(4)):
                        o.write(f.decrypt(i.read(int.from_bytes(ln, "big"))))
            elif head[:len(MAGIC)] == MAGIC:  # 0.0.14 single-token files
                i.seek(len(MAGIC))
                salt = i.read(16)
                with open(dst, "wb") as o:
                    o.write(Fernet(_kdf(pw, salt)).decrypt(i.read()))
            else:
                raise UserError("Not a sealed ITCenteral backup")
        except InvalidToken:
            raise UserError("Wrong passphrase, or the file is damaged")


def build(dest: Path, stem: str, p: dict | None = None) -> tuple[Path, list[str]]:
    """Write a backup of the chosen items into `dest`; returns (file, items). Sealed with the passphrase when one is set."""
    p = p or policy()
    items = selected_items(p)
    dest.mkdir(parents=True, exist_ok=True)
    zpath = dest / (stem + ".zip.part")
    with tempfile.TemporaryDirectory() as tmp:
        with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as z:
            for it in items:
                if it == "database":
                    snap = Path(tmp) / "itcenteral.db"
                    src, dst = sqlite3.connect(str(config.DB_PATH)), sqlite3.connect(str(snap))
                    try:
                        src.backup(dst)  # consistent even while the server is writing
                    finally:
                        dst.close()
                        src.close()
                    z.write(snap, "itcenteral.db")
                elif it == "system":
                    for nm, txt in osbackup.system_info().items():
                        z.writestr("system-info/" + nm, txt)
                elif it == "config" and config.CONFIG_FILE.exists():
                    z.write(config.CONFIG_FILE, "config.json")
                elif it == "keys":
                    for k in ("vault.key", "jwt.key"):
                        if (config.DATA_DIR / k).exists():
                            z.write(config.DATA_DIR / k, k)
                elif it == "tls":
                    _add_tree(z, config.DATA_DIR / "tls", "tls")
                elif it == "plugins":
                    _add_tree(z, config.PLUGIN_DIR, "plugins")
                elif it == "uploads":
                    _add_tree(z, config.DATA_DIR / "uploads", "uploads")
                elif it == "lang":
                    _add_tree(z, config.DATA_DIR / "lang", "lang")
                elif it == "logs":
                    _add_tree(z, config.LOG_DIR, "logs")
            z.writestr("MANIFEST.json", json.dumps({"version": __version__, "created": time.time(), "scope": p["scope"], "items": items}))
    pw = _passphrase(p)
    if pw:
        out = dest / (stem + ".itcbak.part")
        _seal_file(zpath, out, pw)
        zpath.unlink()
        return out, items
    return zpath, items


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


def _stem_of(name: str) -> str:
    m = NAME_RE.match(name)
    return m.group(1) if m else name


def _expire_sets(files: list[tuple[str, float]], p: dict) -> list[str]:
    """Retention works on backup sets (the data archive and the operating-system image made together share a time stamp)."""
    sets: dict[str, float] = {}
    for n, ts in files:
        k = _stem_of(n)
        sets[k] = max(sets.get(k, 0), ts)
    doomed = set(_expire(list(sets.items()), p))
    return [n for n, _ in files if _stem_of(n) in doomed]


def run_backup(actor: str = "schedule", log=None) -> dict:
    log = log or (lambda m: None)
    if not _lock.acquire(blocking=False):
        raise UserError("A backup is already running")
    staging = None
    try:
        p = policy()
        rem_on = p["remote"]["enabled"]
        if not p["local_enabled"] and not rem_on:
            raise UserError("Choose where backups go: this server, an SFTP server, or both")
        d = local_dir(p) if p["local_enabled"] else config.DATA_DIR / "backup-staging"
        d.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass
        if not p["local_enabled"]:
            staging = d
        stem = time.strftime("itcenteral-backup-%Y%m%d-%H%M%S", time.localtime())
        log("Backing up: " + ", ".join(selected_items(p)))
        part, items = build(d, stem, p)
        name = stem + (".itcbak" if part.name.endswith(".itcbak.part") else ".zip")
        os.replace(part, d / name)
        files = [d / name]
        if "system" in items:
            skip = [str(d), str(config.DATA_DIR / "backups"), str(config.DATA_DIR / "backup-staging"), str(local_dir(p))]
            img = osbackup.capture_image(d, stem, p["os_target"], p["keep_last"] or 7, skip, log)
            if img.name.endswith(".tar.gz") and _passphrase(p):
                sealed = img.with_name(img.name + ".itcbak")
                log("Sealing the operating-system archive")
                _seal_file(img, sealed, _passphrase(p))
                img.unlink()
                img = sealed
            files.append(img)
        size = sum(f.stat().st_size for f in files)
        removed = []
        if p["local_enabled"]:
            for n in _expire_sets([(f.name, f.stat().st_mtime) for f in d.iterdir() if NAME_RE.match(f.name)], p):
                (d / n).unlink(missing_ok=True)
                removed.append(n)
        remote_msg = ""
        if rem_on:
            try:
                t, sftp = _open_sftp(p["remote"])
                try:
                    _mkdirs(sftp, p["remote"]["path"])
                    for f in files:
                        log("Copying " + f.name + " to the SFTP server")
                        sftp.put(str(f), p["remote"]["path"] + "/" + f.name + ".part")
                        sftp.rename(p["remote"]["path"] + "/" + f.name + ".part", p["remote"]["path"] + "/" + f.name)
                    ritems = [(a.filename, a.st_mtime) for a in sftp.listdir_attr(p["remote"]["path"]) if NAME_RE.match(a.filename)]
                    for n in _expire_sets(ritems, p):
                        sftp.remove(p["remote"]["path"] + "/" + n)
                        removed.append("remote:" + n)
                finally:
                    sftp.close()
                    t.close()
                remote_msg = "; copied to the SFTP server"
            except Exception as e:  # noqa: BLE001 - a local copy still exists
                logger.warning("SFTP backup copy failed: %r", e)
                remote_msg = ("; SFTP copy FAILED: the server refused the settings or host key, details are in the server log" if isinstance(e, UserError)
                              else "; SFTP copy FAILED: could not copy, details are in the server log")
                if not p["local_enabled"]:
                    raise UserError("The backup was made but could not be copied to the SFTP server, and nothing is kept on this server" + remote_msg[1:])
        status = f"{stem} ({size // 1024} KB, {p['scope']}, {len(files)} file{'s' if len(files) > 1 else ''}){remote_msg}"
        p = policy()
        p["last_run"], p["last_status"] = time.time(), ("failed: " if "FAILED" in remote_msg else "ok: ") + status
        db.set_setting("backup_policy", p)
        db.audit(actor, "backup_run", stem, status)
        if "FAILED" in remote_msg:
            hooks.emit("backup.failed", {"error": remote_msg})
        return {"name": name, "files": [f.name for f in files], "size": size, "removed": removed, "message": status, "items": items}
    except Exception as e:
        p = policy()
        logger.warning("backup failed: %r", e)
        p["last_run"], p["last_status"] = time.time(), "failed: " + (str(e)[:300] if isinstance(e, PublicError) else "details are in the server log")
        db.set_setting("backup_policy", p)
        hooks.emit("backup.failed", {"error": "see the server log"})
        if isinstance(e, PublicError):
            raise
        raise UserError("Backup failed; details are in the server log")
    finally:
        if staging:
            shutil.rmtree(staging, ignore_errors=True)
        _lock.release()


def remote_backups() -> list[dict]:
    p = policy()
    if not p["remote"]["enabled"]:
        return []
    t, sftp = _open_sftp(p["remote"])
    try:
        return sorted(({"name": a.filename, "size": a.st_size, "ts": a.st_mtime} for a in sftp.listdir_attr(p["remote"]["path"]) if NAME_RE.match(a.filename)),
                      key=lambda x: -x["ts"])
    except IOError:
        return []
    finally:
        sftp.close()
        t.close()


def list_backups() -> list[dict]:
    d = local_dir()
    if not d.exists():
        return []
    return sorted(({"name": f.name, "size": f.stat().st_size, "ts": f.stat().st_mtime, "sealed": f.suffix == ".itcbak",
                    "kind": "os" if NAME_RE.match(f.name).group(2) else "data"} for f in d.iterdir() if NAME_RE.match(f.name)), key=lambda x: -x["ts"])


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


def _open_backup(name: str, passphrase: str, tmp: Path) -> zipfile.ZipFile:
    """Open a backup (decrypting it into `tmp` when sealed) as a zip file."""
    f = backup_path(name)
    if f.suffix == ".itcbak":
        pw = passphrase or _passphrase(policy())
        if not pw:
            raise UserError("This backup is sealed: enter its passphrase")
        plain = tmp / "plain.zip"
        _unseal_file(f, plain, pw)
        f = plain
    try:
        return zipfile.ZipFile(f)
    except zipfile.BadZipFile:
        raise UserError("The backup cannot be read: it is damaged or not an ITCenteral backup")


def _verify_os(name: str, passphrase: str) -> dict:
    """Operating-system part: read the archive from start to end (so damage anywhere is found) and count what is in it."""
    import tarfile
    f = backup_path(name)
    if f.suffix == ".txt":
        return {"ok": True, "integrity": "image kept by the operating system's own backup tool", "kind": "os", "files": 0, "items": ["system"], "scope": "full", "note": f.read_text()[:600]}
    with tempfile.TemporaryDirectory() as t:
        src = f
        if f.suffix == ".itcbak":
            pw = passphrase or _passphrase(policy())
            if not pw:
                raise UserError("This backup is sealed: enter its passphrase")
            src = Path(t) / "os.tar.gz"
            _unseal_file(f, src, pw)
        n = size = 0
        try:
            with tarfile.open(src, "r|gz") as tf:
                for mem in tf:
                    n += 1
                    size += max(mem.size, 0)
        except (tarfile.TarError, EOFError, OSError) as e:
            logger.info("os archive unreadable: %r", e)
            raise UserError("The operating-system archive is damaged or incomplete")
    return {"ok": True, "integrity": "ok", "kind": "os", "files": n, "bytes": size, "items": ["system"], "scope": "full"}


def verify(name: str, passphrase: str = "") -> dict:
    """Open a backup the way a restore would: decrypt, check every file and run an SQLite integrity check on the database snapshot."""
    m = NAME_RE.match(name)
    if m and m.group(2):
        return _verify_os(name, passphrase)
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        z = _open_backup(name, passphrase, tmp)
        try:
            bad = z.testzip()
            if bad:
                raise UserError("A file inside the backup is damaged")
            names = z.namelist()
            res, n_dev, n_usr = "not included", None, None
            if "itcenteral.db" in names:
                z.extract("itcenteral.db", tmp)
                c = sqlite3.connect(str(tmp / "itcenteral.db"))
                try:
                    res = c.execute("PRAGMA integrity_check").fetchone()[0]
                    n_dev = c.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
                    n_usr = c.execute("SELECT COUNT(*) FROM users").fetchone()[0]
                except sqlite3.DatabaseError:
                    res = "the database inside is damaged"
                finally:
                    c.close()
            mf = json.loads(z.read("MANIFEST.json")) if "MANIFEST.json" in names else {}
        finally:
            z.close()
    items = mf.get("items") or [i for i, (_, f) in COMPONENTS.items() if f and any(n == f or n.startswith(f + "/") for n in names)]
    return {"ok": res in ("ok", "not included"), "integrity": res, "devices": n_dev, "users": n_usr, "files": len(names), "version": mf.get("version"),
            "scope": mf.get("scope", "custom"), "items": items, "has_keys": "vault.key" in names}


# --------------------------------------------------------------------------- restore (staged, applied at the next start)
PENDING = "restore-pending"


def _safe_member(n: str) -> bool:
    return bool(n) and not n.startswith("/") and ".." not in n.split("/") and ":" not in n and "\\" not in n


def stage_restore(name: str, items: list[str], passphrase: str = "") -> dict:
    """Unpack the chosen items of a backup into <data>/restore-pending. They replace the live files when the server starts next;
    the files they replace are moved to <data>/restore-previous-<time>, so nothing is deleted."""
    chosen = [i for i in COMPONENTS if i in items]
    if not chosen:
        raise UserError("Choose what to restore")
    dest = config.DATA_DIR / PENDING
    shutil.rmtree(dest, ignore_errors=True)
    dest.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory() as t:
        z = _open_backup(name, passphrase, Path(t))
        try:
            n = 0
            for it in chosen:
                target = COMPONENTS[it][1] if it != "keys" else None
                for m in z.namelist():
                    if not _safe_member(m):
                        continue
                    if (it == "keys" and m in ("vault.key", "jwt.key")) or (target and (m == target or m.startswith(target + "/"))):
                        z.extract(m, dest)
                        n += 1
        finally:
            z.close()
    if not n:
        shutil.rmtree(dest, ignore_errors=True)
        raise UserError("The backup does not contain the chosen items")
    (dest / "ITEMS.json").write_text(json.dumps(chosen))
    return {"staged": n, "items": chosen}


def cancel_restore() -> None:
    shutil.rmtree(config.DATA_DIR / PENDING, ignore_errors=True)


def pending_restore() -> dict | None:
    f = config.DATA_DIR / PENDING / "ITEMS.json"
    return {"items": json.loads(f.read_text())} if f.is_file() else None


def apply_pending_restore(data_dir: Path | None = None) -> bool:
    """Run once at start-up, before the database is opened."""
    data_dir = data_dir or config.DATA_DIR
    pend = data_dir / PENDING
    if not (pend / "ITEMS.json").is_file():
        return False
    prev = data_dir / time.strftime("restore-previous-%Y%m%d-%H%M%S")
    prev.mkdir(mode=0o700, exist_ok=True)
    for entry in list(pend.iterdir()):
        if entry.name == "ITEMS.json":
            continue
        live = data_dir / entry.name
        if live.exists():
            shutil.move(str(live), str(prev / entry.name))
        if entry.name == "itcenteral.db":  # stale WAL files belong to the database that was just moved away
            for ext in ("-wal", "-shm"):
                w = data_dir / ("itcenteral.db" + ext)
                if w.exists():
                    shutil.move(str(w), str(prev / w.name))
        shutil.move(str(entry), str(live))
    shutil.rmtree(pend, ignore_errors=True)
    logger.warning("backup restored at start-up; the replaced files are in %s", prev)
    return True


def delete_backup(name: str) -> None:
    backup_path(name).unlink()


def backup_due(now: float | None = None, p: dict | None = None) -> bool:
    p = p or policy()
    if not p["enabled"]:
        return False
    now = now or time.time()
    last = p["last_run"] or 0
    lt = time.localtime(now)
    if p["days"] and lt.tm_wday not in p["days"]:
        return False
    if p["time"]:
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
