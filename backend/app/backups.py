"""Backup plans, schedules, history, server-side storage and restores.

A plan says what to back up (the entire machine, chosen volumes, or chosen files and folders), where it goes and when it runs.
It targets either this server or any computer with an agent. The work is done by the scripts in `bkscripts` (run locally for this
server, by the agent for other computers). Archives that end up on this server (uploaded by an agent, or written into a folder
here) can be sealed with a passphrase, copied to an SFTP server and expired by the plan's retention rule.
"""
import base64
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import threading
import time
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from . import agent, bkscripts, config, db, hooks, osbackup, security
from .errors import PublicError, UserError

logger = logging.getLogger("itcenteral.backups")
NAME_RE = re.compile(r"^itcenteral-backup-(\d{8}-\d{6})(-[A-Za-z0-9._-]{1,60})?\.(tar\.gz|tar\.gz\.itcbak|info\.txt)$")
MAGIC, MAGIC2, CHUNK = b"ITCBAK1", b"ITCBAK2", 4 * 1024 * 1024
_run_lock: dict[int, threading.Lock] = {}
STORE = config.DATA_DIR / "backups"
UPLOADS = config.DATA_DIR / "agent-uploads"


# --------------------------------------------------------------------------- storage settings (passphrase and SFTP) shared by all plans
STORAGE_DEFAULT = {"passphrase": "", "remote": {"host": "", "port": 22, "credential_id": None, "path": "", "hostkey": ""}}


def storage() -> dict:
    s = json.loads(json.dumps(STORAGE_DEFAULT))
    saved = db.get_setting("backup_storage", {}) or {}
    s["passphrase"] = saved.get("passphrase", "")
    s["remote"].update(saved.get("remote") or {})
    return s


def public_storage() -> dict:
    s = storage()
    return {"passphrase_set": bool(s["passphrase"]), "remote": {k: v for k, v in s["remote"].items() if k != "hostkey"} | {"trusted": bool(s["remote"]["hostkey"])},
            "store_dir": str(STORE), "host": osbackup.readiness()}


def save_storage(body: dict) -> dict:
    s = storage()
    pw = body.get("passphrase")
    if isinstance(pw, str) and pw:
        if len(pw) < 8:
            raise UserError("The passphrase needs at least 8 characters")
        s["passphrase"] = security.seal({"p": pw}).decode()
    elif body.get("clear_passphrase"):
        s["passphrase"] = ""
    r = body.get("remote") or {}
    host = str(r.get("host") or "").strip()
    if host:
        path = str(r.get("path") or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9.\-:]{1,253}", host):
            raise UserError("Enter the host name or address of the SFTP server")
        if not path.startswith("/") or ".." in path.split("/"):
            raise UserError("The remote folder must be a full path such as /backups/itcenteral")
        if not r.get("credential_id") or not db.one("SELECT 1 FROM credentials WHERE id=?", (int(r["credential_id"]),)):
            raise UserError("Choose a saved credential for the SFTP server")
        rem = s["remote"]
        port = int(r.get("port") or 22)
        if (rem["host"], rem["port"]) != (host, port):
            rem["hostkey"] = ""    # a different server: trust it again on first use
        rem.update(host=host, port=port, path=path.rstrip("/") or "/", credential_id=int(r["credential_id"]))
    else:
        s["remote"] = dict(STORAGE_DEFAULT["remote"])
    db.set_setting("backup_storage", s)
    return public_storage()


def _passphrase() -> str:
    p = storage()["passphrase"]
    return security.unseal(p.encode())["p"] if p else ""


def _kdf(passphrase: str, salt: bytes) -> bytes:
    return base64.urlsafe_b64encode(Scrypt(salt=salt, length=32, n=2 ** 15, r=8, p=1).derive(passphrase.encode()))


def seal_file(src: Path, dst: Path, pw: str) -> None:
    """Encrypt in 4 MB pieces (each its own Fernet token) so a large backup never has to fit in memory."""
    salt = os.urandom(16)
    f = Fernet(_kdf(pw, salt))
    with open(src, "rb") as i, open(dst, "wb") as o:
        o.write(MAGIC2 + salt)
        while chunk := i.read(CHUNK):
            tok = f.encrypt(chunk)
            o.write(len(tok).to_bytes(4, "big") + tok)


def unseal_stream(src: Path, pw: str):
    """Yield the decrypted bytes of a sealed backup."""
    with open(src, "rb") as i:
        head = i.read(len(MAGIC2))
        try:
            if head == MAGIC2:
                f = Fernet(_kdf(pw, i.read(16)))
                while ln := i.read(4):
                    yield f.decrypt(i.read(int.from_bytes(ln, "big")))
            elif head[:len(MAGIC)] == MAGIC:
                i.seek(len(MAGIC))
                salt = i.read(16)
                yield Fernet(_kdf(pw, salt)).decrypt(i.read())
            else:
                raise UserError("Not a sealed ITCenteral backup")
        except InvalidToken:
            raise UserError("Wrong passphrase, or the file is damaged")


def unseal_file(src: Path, dst: Path, pw: str) -> None:
    with open(dst, "wb") as o:
        for b in unseal_stream(src, pw):
            o.write(b)


# --------------------------------------------------------------------------- plans
def host_family() -> str:
    return {"Windows": "windows", "Darwin": "macos"}.get(osbackup.SYSTEM, "linux")


def _row(p: dict) -> dict:
    p = dict(p)
    p["items"] = json.loads(p.get("items") or "[]")
    p["days"] = json.loads(p.get("days") or "[]")
    p["enabled"] = bool(p["enabled"])
    p["sftp"] = bool(p["sftp"])
    if p["device_id"]:
        d = db.one("SELECT name, os_family, status FROM devices WHERE id=?", (p["device_id"],)) or {}
        p["target"], p["os_family"], p["target_status"] = d.get("name", "(deleted)"), d.get("os_family", ""), d.get("status", "")
    else:
        p["target"], p["os_family"], p["target_status"] = "This server", host_family(), "online"
    return p


def plans() -> list[dict]:
    return [_row(p) for p in db.q("SELECT * FROM backup_plans ORDER BY device_id IS NOT NULL, name COLLATE NOCASE")]


def get_plan(pid: int) -> dict:
    p = db.one("SELECT * FROM backup_plans WHERE id=?", (pid,))
    if not p:
        raise UserError("Backup plan not found")
    return _row(p)


def save_plan(body: dict, pid: int | None = None) -> dict:
    dev_id = body.get("device_id") or None
    if dev_id:
        d = db.one("SELECT * FROM devices WHERE id=?", (int(dev_id),))
        if not d or d["os_family"] not in ("windows", "linux", "macos"):
            raise UserError("Choose a Windows, Linux or macOS computer with the agent installed")
        if not d.get("agent_token_hash"):
            raise UserError("Install the agent on that computer first")
        fam = d["os_family"]
    else:
        fam = host_family()
    name = str(body.get("name") or "").strip()[:80]
    if not name:
        raise UserError("Give the plan a name")
    typ, dest_kind = body.get("type"), body.get("dest_kind")
    items, dest = bkscripts.validate(fam, typ, body.get("items") or [], dest_kind, body.get("dest") or "")
    if not dev_id and dest_kind == "server":
        raise UserError("This server's own backups go to a folder, drive or share")
    t = str(body.get("time") or "")
    if t and not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", t):
        raise UserError("Time of day must look like 02:30")
    days = sorted({int(x) for x in (body.get("days") or []) if str(x).isdigit() and 0 <= int(x) <= 6})
    iv = int(body.get("interval_hours") or 24)
    if not 1 <= iv <= 24 * 90:
        raise UserError("Back up every 1 hour to 90 days")
    kl, kd = int(body.get("keep_last") or 0), int(body.get("keep_days") or 0)
    if not (0 <= kl <= 1000 and 0 <= kd <= 3650) or (kl == 0 and kd == 0):
        raise UserError("Keep at least the last N backups or backups newer than N days (both may be set)")
    sftp = bool(body.get("sftp"))
    if sftp:
        if not storage()["remote"]["host"]:
            raise UserError("Set up the SFTP server under Backup storage first")
        if typ == "full" and fam == "windows" or (fam == "windows" and typ == "volumes"):
            raise UserError("Windows images stay where Windows Server Backup writes them; they cannot be copied to SFTP")
    vals = dict(name=name, device_id=int(dev_id) if dev_id else None, type=typ, items=json.dumps(items), dest_kind=dest_kind, dest=dest,
                days=json.dumps(days), time=t or ("02:00" if days else ""), interval_hours=iv, enabled=int(bool(body.get("enabled", True))),
                keep_last=kl, keep_days=kd, sftp=int(sftp))
    if pid:
        get_plan(pid)
        db.update("backup_plans", pid, **vals)
    else:
        pid = db.insert("backup_plans", created=time.time(), **vals)
    return get_plan(pid)


def delete_plan(pid: int) -> None:
    get_plan(pid)
    db.run("DELETE FROM backup_plans WHERE id=?", (pid,))


def due(p: dict, now: float | None = None) -> bool:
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
    from . import ops
    for r in db.q("SELECT id,plan_id FROM backup_runs WHERE status='running'"):   # a run nobody is working on (server restarted) is not still running
        if r["plan_id"] not in _running:
            db.update("backup_runs", r["id"], status="failed", finished=time.time(), detail="Interrupted: the server stopped or restarted while this backup was running.")
    for p in plans():
        if p["id"] in _running or not due(p):
            continue
        if p["device_id"] and p["target_status"] != "online" and p["dest_kind"] != "server":
            pass   # queued jobs wait for the machine to come back
        db.update("backup_plans", p["id"], last_run=time.time())   # claim this slot before the job starts
        ops.submit("backup", p["target"], lambda lg, i=p["id"]: run_plan(i, "schedule", lg), "schedule")


# --------------------------------------------------------------------------- running a plan
_running: set[int] = set()
_RESULT = re.compile(r"^ITC-RESULT size=(\d+) name=(.+)$", re.M)


def _run_local(script: str, os_family: str, log) -> tuple[int, str]:
    env = {**os.environ}
    with tempfile.TemporaryDirectory() as t:
        if os_family == "windows":
            f = Path(t) / "backup.ps1"
            f.write_text(script, encoding="utf-8-sig")
            cmd = ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(f)]
        else:
            f = Path(t) / "backup.sh"
            f.write_text(script)
            cmd = ["bash" if shutil.which("bash") else "sh", str(f)]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", env=env, stdin=subprocess.DEVNULL)
        out = []
        assert proc.stdout
        for line in proc.stdout:
            out.append(line)
            log(line.rstrip()[:300])
        return proc.wait(), "".join(out)


def target_dir(device_id: int | None) -> Path:
    return UPLOADS / str(int(device_id)) if device_id else STORE


def _tar_names(text: str) -> list[tuple[str, int]]:
    return [(m.group(2).strip(), int(m.group(1))) for m in _RESULT.finditer(text)]


class _Progress:
    """Keeps the last lines of a running backup in its run record (and a percentage when the tool prints one), so the UI can show it."""
    def __init__(self, run_id: int):
        self.run_id, self.lines, self.last, self.pct = run_id, [], 0.0, None

    def _save(self, force: bool = False) -> None:
        now = time.time()
        if force or now - self.last >= 1.5:
            self.last = now
            db.update("backup_runs", self.run_id, progress="\n".join(self.lines)[-4000:], pct=self.pct, updated=now)

    def add(self, line: str) -> None:
        line = (line or "").strip()
        if not line:
            return
        self.lines = (self.lines + [line])[-60:]
        m = re.findall(r"(\d{1,3})\s?%", line)
        if m and 0 <= int(m[-1]) <= 100:
            self.pct = float(m[-1])
        self._save()

    def replace(self, tail: str) -> None:
        self.lines = [x.strip() for x in tail.splitlines() if x.strip()][-60:]
        m = re.findall(r"(\d{1,3})\s?%", tail)
        if m and 0 <= int(m[-1]) <= 100:
            self.pct = float(m[-1])
        self._save(True)


def run_plan(pid: int, actor: str = "schedule", log=None) -> dict:
    base_log = log or (lambda m: None)
    p = get_plan(pid)
    if pid in _running:
        raise UserError("This plan is already running")
    _running.add(pid)
    started = time.time()
    run_id = db.insert("backup_runs", plan_id=pid, device_id=p["device_id"], plan_name=p["name"], target=p["target"], type=p["type"],
                       started=started, status="running", actor=actor, updated=started, progress="Starting...")
    prog = _Progress(run_id)

    def log(m):
        base_log(m)
        prog.add(m)
    try:
        items, dest = bkscripts.validate(p["os_family"], p["type"], p["items"], p["dest_kind"], p["dest"])
        script = bkscripts.backup_script(p["os_family"], p["type"], items, p["dest_kind"], dest, p["keep_last"], p["keep_days"])
        if p["device_id"]:
            dev = db.one("SELECT * FROM devices WHERE id=?", (p["device_id"],))
            if not dev:
                raise UserError("The computer was deleted")
            log(f"Queued for {dev['name']}; it starts as soon as the agent is online")
            r = agent.run(dev, script, timeout=12 * 3600, actor=actor, queue=True, progress=prog.replace)
            rc, text = r.rc, (r.out + ("\n" + r.err if r.err else ""))
        else:
            if p["type"] == "full" and not osbackup.is_elevated():
                raise UserError("ITCenteral is not running as administrator/root, so it cannot back up the whole server. Run it as a service or elevated.")
            rc, text = _run_local(script, p["os_family"], log)
        if rc != 0:
            raise UserError("The backup failed: " + (text.strip().splitlines()[-1][:300] if text.strip() else f"exit code {rc}"))
        files = _tar_names(text)
        removed: list[str] = []
        note = ""
        # archives that now live on this server: seal, expire and optionally copy to SFTP
        if p["dest_kind"] == "server":
            folder = target_dir(p["device_id"])
        elif not p["device_id"] and (p["os_family"] != "windows" or p["type"] == "files"):
            folder = Path(dest)
        else:
            folder = None   # images, or archives kept on the computer itself
        if folder:
            names = _finish_server_files(folder, [n for n, _ in files], p, log)
            files = [(n, (folder / n).stat().st_size) for n in names if (folder / n).exists()]
            removed = _expire_folder(folder, p)
            if p["sftp"]:
                note = _push_sftp(folder, names, p, removed, log)
        size = sum(s for _, s in files)
        status = f"{len(files)} archive(s), {size // 1024} KB" + (f"; {note}" if note else "") if files else (text.strip().splitlines()[-1][:200] if text.strip() else "done")
        ok = "FAILED" not in note
        db.update("backup_runs", run_id, finished=time.time(), status="ok" if ok else "failed", size=size, files=json.dumps([n for n, _ in files]),
                  dest=(dest or "this server"), detail=text[-6000:], pct=100.0 if ok else prog.pct, updated=time.time(), progress=("Finished: " + status)[-4000:])
        db.update("backup_plans", pid, last_run=time.time(), last_status=("ok: " if ok else "failed: ") + status)
        db.audit(actor, "backup_run", p["name"], status)
        if not ok:
            hooks.emit("backup.failed", {"error": note})
        return {"run": run_id, "files": [n for n, _ in files], "size": size, "removed": removed, "message": status}
    except Exception as e:  # noqa: BLE001
        msg = str(e)[:300] if isinstance(e, PublicError) else "details are in the server log"
        if not isinstance(e, PublicError):
            logger.exception("backup plan %s failed", pid)
        db.update("backup_runs", run_id, finished=time.time(), status="failed", detail=(msg + "\n\n" + "\n".join(prog.lines))[-6000:], updated=time.time())
        db.update("backup_plans", pid, last_run=time.time(), last_status="failed: " + msg)
        hooks.emit("backup.failed", {"error": msg, "plan": p["name"]})
        if isinstance(e, PublicError):
            raise
        raise UserError("Backup failed; details are in the server log")
    finally:
        _running.discard(pid)


def _finish_server_files(folder: Path, names: list[str], p: dict, log) -> list[str]:
    """Seal new tar archives with the passphrase (when one is set). Returns the final file names."""
    pw = _passphrase()
    out = []
    for n in names:
        f = folder / n
        if not f.is_file() or not NAME_RE.match(n):
            continue
        if pw and n.endswith(".tar.gz"):
            log("Sealing " + n)
            sealed = folder / (n + ".itcbak")
            seal_file(f, sealed, pw)
            f.unlink()
            n += ".itcbak"
        out.append(n)
    return out


def _stem_of(name: str) -> str:
    m = NAME_RE.match(name)
    return m.group(1) if m else name


def expire(files: list[tuple[str, float]], keep_last: int, keep_days: int) -> list[str]:
    """Names to delete. Retention works on backup sets (archives and the info file made together share a time stamp);
    a set is kept when either rule keeps it (the newest `keep_last`, or newer than `keep_days`)."""
    sets: dict[str, float] = {}
    for n, ts in files:
        k = _stem_of(n)
        sets[k] = max(sets.get(k, 0), ts)
    ordered = sorted(sets.items(), key=lambda x: x[1], reverse=True)
    cutoff = time.time() - keep_days * 86400 if keep_days else None
    doomed = {k for i, (k, ts) in enumerate(ordered) if not ((keep_last and i < keep_last) or (cutoff is not None and ts >= cutoff))}
    return [n for n, _ in files if _stem_of(n) in doomed]


def _expire_folder(folder: Path, p: dict) -> list[str]:
    if not folder.is_dir():
        return []
    items = [(f.name, f.stat().st_mtime) for f in folder.iterdir() if f.is_file() and NAME_RE.match(f.name)]
    gone = expire(items, p["keep_last"], p["keep_days"])
    for n in gone:
        (folder / n).unlink(missing_ok=True)
    return gone


# --------------------------------------------------------------------------- SFTP copy
def _open_sftp():
    import paramiko
    rem = storage()["remote"]
    if not rem["host"]:
        raise UserError("No SFTP server is set up under Backup storage")
    cred = security.get_credential(rem["credential_id"])
    if not cred:
        raise UserError("The credential for the SFTP server no longer exists")
    t = paramiko.Transport((rem["host"], rem["port"]))
    t.banner_timeout = 15
    t.start_client(timeout=15)
    fp = hashlib.sha256(t.get_remote_server_key().asbytes()).hexdigest()
    if rem["hostkey"] and rem["hostkey"] != fp:
        t.close()
        raise UserError("The SFTP server's host key changed since it was first trusted. Save the SFTP settings again to trust it.")
    if not rem["hostkey"]:
        s = storage()
        s["remote"]["hostkey"] = fp
        db.set_setting("backup_storage", s)
    if cred["kind"] == "ssh_key":
        import io
        pkey = None
        for cls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
            try:
                pkey = cls.from_private_key(io.StringIO(cred["private_key"]), password=cred.get("passphrase") or None)
                break
            except Exception:  # noqa: BLE001
                continue
        if not pkey:
            t.close()
            raise UserError("Could not load the SSH key for the SFTP server")
        t.auth_publickey(cred["username"], pkey)
    else:
        t.auth_password(cred["username"], cred.get("password", ""))
    return t, paramiko.SFTPClient.from_transport(t), rem["path"]


def _mkdirs(sftp, path: str) -> None:
    cur = ""
    for part in [x for x in path.split("/") if x]:
        cur += "/" + part
        try:
            sftp.stat(cur)
        except IOError:
            sftp.mkdir(cur)


def _label(p: dict) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", p["target"])[:60] or "server"


def _push_sftp(folder: Path, names: list[str], p: dict, removed: list[str], log) -> str:
    try:
        t, sftp, base = _open_sftp()
        try:
            rpath = base.rstrip("/") + "/" + _label(p)
            _mkdirs(sftp, rpath)
            for n in names:
                log("Copying " + n + " to the SFTP server")
                sftp.put(str(folder / n), rpath + "/" + n + ".part")
                sftp.rename(rpath + "/" + n + ".part", rpath + "/" + n)
            ritems = [(a.filename, a.st_mtime) for a in sftp.listdir_attr(rpath) if NAME_RE.match(a.filename)]
            for n in expire(ritems, p["keep_last"], p["keep_days"]):
                sftp.remove(rpath + "/" + n)
                removed.append("remote:" + n)
        finally:
            sftp.close()
            t.close()
        return "copied to the SFTP server"
    except Exception as e:  # noqa: BLE001 - the copy on this server still exists
        logger.warning("SFTP backup copy failed: %r", e)
        return "SFTP copy FAILED (" + (str(e)[:150] if isinstance(e, UserError) else "details are in the server log") + ")"


def remote_backups() -> list[dict]:
    if not storage()["remote"]["host"]:
        return []
    t, sftp, base = _open_sftp()
    out = []
    try:
        for d in sftp.listdir_attr(base):
            if str(d.st_mode)[:2] in ("16", "17") or (d.st_mode or 0) & 0o040000:
                try:
                    for a in sftp.listdir_attr(base.rstrip("/") + "/" + d.filename):
                        if NAME_RE.match(a.filename):
                            out.append({"name": a.filename, "folder": d.filename, "size": a.st_size, "ts": a.st_mtime})
                except IOError:
                    continue
    except IOError:
        pass
    finally:
        sftp.close()
        t.close()
    return sorted(out, key=lambda x: -x["ts"])


# --------------------------------------------------------------------------- what is stored on this server
def folders() -> dict[str, Path]:
    """Folders on this server that hold backups: key -> path. The keys are what the API accepts (never a path from the request)."""
    out: dict[str, Path] = {}
    for p in db.q("SELECT * FROM backup_plans WHERE device_id IS NULL AND dest_kind IN ('local','share')"):
        if p["type"] == "files" or host_family() != "windows" or p["type"] == "files":
            out[f"plan{p['id']}"] = Path(p["dest"])
    if UPLOADS.is_dir():
        for d in UPLOADS.iterdir():
            if d.is_dir() and d.name.isdigit():
                out[f"dev{d.name}"] = d
    return out


def _label_for(key: str) -> str:
    if key.startswith("plan"):
        r = db.one("SELECT name FROM backup_plans WHERE id=?", (int(key[4:]),))
        return "This server: " + (r["name"] if r else key)
    r = db.one("SELECT name FROM devices WHERE id=?", (int(key[3:]),))
    return (r["name"] if r else "deleted computer") + " (stored here)"


def list_files() -> list[dict]:
    rows = []
    for key, d in folders().items():
        if not d.is_dir():
            continue
        for f in d.iterdir():
            if f.is_file() and NAME_RE.match(f.name):
                st = f.stat()
                rows.append({"folder": key, "source": _label_for(key), "name": f.name, "size": st.st_size, "ts": st.st_mtime,
                             "sealed": f.name.endswith(".itcbak"), "kind": "info" if f.name.endswith(".info.txt") else "archive"})
    return sorted(rows, key=lambda x: -x["ts"])


def file_path(key: str, name: str) -> Path:
    """The backup file `name` in the folder `key`. The path comes from the folder listing, never from the request."""
    if not NAME_RE.fullmatch(name or ""):
        raise UserError("Not a backup file name")
    d = folders().get(key)
    if not d:
        raise UserError("Backup folder not found")
    base = os.path.realpath(str(d))
    for f in os.scandir(base) if os.path.isdir(base) else []:
        if f.name == name and f.is_file(follow_symlinks=False) and os.path.dirname(os.path.realpath(f.path)) == base:
            return Path(os.path.realpath(f.path))
    raise UserError("Backup not found")


def delete_file(key: str, name: str) -> None:
    file_path(key, name).unlink()


def verify(key: str, name: str, passphrase: str = "") -> dict:
    """Read the archive from start to end (so damage anywhere is found) and count what is in it."""
    f = file_path(key, name)
    if name.endswith(".info.txt"):
        return {"ok": True, "integrity": "text file", "files": 0}
    pw = passphrase or _passphrase()
    with tempfile.TemporaryDirectory() as t:
        src = f
        if name.endswith(".itcbak"):
            if not pw:
                raise UserError("This backup is sealed: enter its passphrase")
            src = Path(t) / "a.tar.gz"
            unseal_file(f, src, pw)
        n = size = 0
        try:
            with tarfile.open(src, "r|gz") as tf:
                for m in tf:
                    n += 1
                    size += max(m.size, 0)
        except (tarfile.TarError, EOFError, OSError) as e:
            logger.info("archive unreadable: %r", e)
            raise UserError("The archive is damaged or incomplete")
    return {"ok": True, "integrity": "ok", "files": n, "bytes": size}


def download_stream(key: str, name: str):
    """Plain tar.gz bytes of a stored archive (unsealed on the fly) for an agent restoring it."""
    f = file_path(key, name)
    if name.endswith(".itcbak"):
        pw = _passphrase()
        if not pw:
            raise UserError("This backup is sealed and no passphrase is saved on the server")
        yield from unseal_stream(f, pw)
        return
    with open(f, "rb") as fh:
        while chunk := fh.read(1 << 20):
            yield chunk


# --------------------------------------------------------------------------- restore
def restore_here(key: str, name: str, target: str, passphrase: str = "") -> dict:
    """Extract an archive held on this server into a folder on this server (tar preserves ownership, permissions, ACLs)."""
    if not name.endswith((".tar.gz", ".tar.gz.itcbak")):
        raise UserError("Choose an archive (.tar.gz) to restore")
    # Restores on this server go into a sub-folder of <data folder>/restores, so a request can never write elsewhere.
    # (Restoring onto a computer with an agent can use any folder, because the agent runs there.)
    leaf = (target or "").strip().replace("\\", "/").rstrip("/").split("/")[-1]
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}", leaf):
        raise UserError("Give a folder name using letters, numbers, dots, dashes or underscores, for example restore-1")
    root = os.path.realpath(os.path.join(str(config.DATA_DIR), "restores"))
    target = os.path.realpath(os.path.join(root, leaf))
    if not target.startswith(root + os.sep):
        raise UserError("Invalid folder name")
    os.makedirs(target, exist_ok=True)
    if os.listdir(target):
        raise UserError("Choose an empty folder, so nothing is overwritten")
    f = file_path(key, name)
    pw = passphrase or _passphrase()
    with tempfile.TemporaryDirectory() as t:
        src = f
        if name.endswith(".itcbak"):
            if not pw:
                raise UserError("This backup is sealed: enter its passphrase")
            src = Path(t) / "a.tar.gz"
            unseal_file(f, src, pw)
        tar = shutil.which("tar")
        if not tar:
            raise UserError("The tar program is not available on this server")
        cmd = [tar, "-xpzf", str(src), "-C", target] + (["--numeric-owner"] if osbackup.SYSTEM != "Windows" else [])
        r = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
        if r.returncode != 0:
            logger.warning("restore failed: %s", r.stderr[-500:])
            raise UserError("The restore failed. Details are in the server log.")
    db.audit("system", "backup_restore", name, target)
    return {"restored": target}


def restore_to_device(device_id: int, key: str, name: str, target: str, actor: str) -> dict:
    d = db.one("SELECT * FROM devices WHERE id=?", (device_id,))
    if not d or not d.get("agent_token_hash"):
        raise UserError("Choose a computer with the agent installed")
    if not name.endswith((".tar.gz", ".tar.gz.itcbak")):
        raise UserError("Choose an archive (.tar.gz) to restore")
    file_path(key, name)   # must exist
    target = bkscripts.check_path(d["os_family"], target, "folder to restore into")
    script = bkscripts.restore_script(d["os_family"], "server", name, target)
    jid = agent.enqueue(d["id"], "restore", script, 12 * 3600, actor, ttl=3600)
    db.update("agent_jobs", jid, file=f"{key}/{name}")
    db.audit(actor, "backup_restore_device", d["name"], f"{name} -> {target}")
    return {"job": jid}


def restore_from_device_path(device_id: int, path: str, target: str, actor: str) -> dict:
    d = db.one("SELECT * FROM devices WHERE id=?", (device_id,))
    if not d or not d.get("agent_token_hash"):
        raise UserError("Choose a computer with the agent installed")
    path = bkscripts.check_path(d["os_family"], path, "archive path")
    if not path.endswith(".tar.gz"):
        raise UserError("Choose a .tar.gz archive")
    target = bkscripts.check_path(d["os_family"], target, "folder to restore into")
    r = agent.run(d, bkscripts.restore_script(d["os_family"], "path", path, target), timeout=12 * 3600, actor=actor)
    if r.rc:
        raise UserError("The restore failed: " + ((r.err or r.out).strip()[-300:] or f"exit code {r.rc}"))
    db.audit(actor, "backup_restore_device", d["name"], f"{path} -> {target}")
    return {"output": r.out.strip()[-1000:]}


# --------------------------------------------------------------------------- guidance for images (cannot be restored by a button)
RECOVERY = {
    "windows": [
        ("Restore volumes or files to the same server (it is running)", "Open an elevated prompt:\n  wbadmin get versions -backupTarget:E:\n  wbadmin start recovery -version:<VERSION> -itemType:Volume -items:D: -backupTarget:E:\nUse -itemType:File -items:D:\\Folder to restore only a folder (add -recursive)."),
        ("Restore the system state", "wbadmin start systemstaterecovery -version:<VERSION> -backupTarget:E:\nOn a domain controller, boot into Directory Services Restore Mode first."),
        ("Bare-metal recovery (a new disk, or different hardware)", "Boot the machine from the Windows installation media (or a recovery drive), choose Repair your computer > Troubleshoot > System Image Recovery "
         "(or Command Prompt, then: wbadmin start sysrecovery -version:<VERSION> -backupTarget:E: -restoreAllVolumes). Choose the backup, tick Install drivers if the storage controller is "
         "new, and the disks to restore. The target disks must be at least as large as the originals. After the first boot, install drivers for the new hardware."),
        ("Network share targets", "Windows Server Backup keeps only the most recent backup on a network share, because each backup replaces the previous one. Use a dedicated backup drive when you need several versions."),
    ],
    "linux": [
        ("Restore files or a volume on the same server", "tar -xpzf itcenteral-backup-...tar.gz -C /restore/here --numeric-owner   (use -C / to restore in place; .itcbak files are sealed: ITCenteral unseals them for you, or run scripts/itcbak.py)"),
        ("Bare-metal recovery or different hardware", "Boot a live Linux system. Recreate the partitions and filesystems listed in the matching .info.txt file (lsblk / sfdisk output), mount them under /mnt, "
         "extract each archive into its mount point with tar -xpzf, then mount --bind /dev /proc /sys, chroot, reinstall the boot loader (grub-install, update-grub) and regenerate the initramfs. "
         "Edit /etc/fstab with the new UUIDs (blkid) and check network interface names."),
    ],
    "macos": [
        ("Restore files or a volume", "tar -xpzf itcenteral-backup-...tar.gz -C /Volumes/Target   (give Terminal Full Disk Access)"),
        ("Bare-metal recovery", "Start macOS Recovery (hold Command-R, or the power button on Apple silicon), reinstall macOS, then use Migration Assistant or extract the data archive with tar. "
         "System volumes of recent macOS versions are sealed and read-only, so the data volume archive is what carries your users and applications."),
    ],
}
