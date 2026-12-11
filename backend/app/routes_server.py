"""Server management API: health, uptime, backups, certificates and the multi-device terminal (all admin-only)."""

import json
import time

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from . import backups as backups_mod, certs, db, ops, serverops
from .deps import dev_or_404, log
from .security import require

router = APIRouter(prefix="/api/server", tags=["server"])
term = APIRouter(prefix="/api/terminal", tags=["terminal"])
cert_router = APIRouter(prefix="/api/certs", tags=["certificates"])


@router.get("/health")
def health(user: dict = Depends(require("admin"))):
    return serverops.health()


@router.get("/uptime")
def uptime(days: int = 30, user: dict = Depends(require("admin"))):
    return serverops.uptime_report(days)


@router.post("/db/check")
def db_check(user: dict = Depends(require("admin"))):
    return serverops.db_check()


@router.post("/db/vacuum")
def db_vacuum(user: dict = Depends(require("admin"))):
    log(user, "db_vacuum", "database")
    return serverops.vacuum()


@router.post("/prune")
def prune(user: dict = Depends(require("admin"))):
    log(user, "prune", "old records")
    return serverops.prune()


class PlanIn(BaseModel):
    name: str = Field(max_length=80)
    device_id: int | None = None          # None = this server
    type: str = Field(pattern="^(full|volumes|files)$")
    items: list[str] = Field(default_factory=list, max_length=200)
    dest_kind: str = Field("local", pattern="^(local|share|server)$")
    dest: str = Field("", max_length=500)
    days: list[int] = Field(default_factory=list, max_length=7)
    time: str = Field("", max_length=5)
    interval_hours: int = Field(24, ge=1, le=2160)
    enabled: bool = True
    keep_last: int = Field(7, ge=0, le=1000)
    keep_days: int = Field(30, ge=0, le=3650)
    sftp: bool = False


class StorageIn(BaseModel):
    passphrase: str = Field("", max_length=200)
    clear_passphrase: bool = False
    remote: dict = Field(default_factory=dict)


@router.get("/backups")
def backups(user: dict = Depends(require("admin"))):
    runs = db.q("SELECT id,plan_id,plan_name,target,type,started,finished,status,size,files,dest,actor,pct,updated FROM backup_runs ORDER BY id DESC LIMIT 60")
    return {"plans": backups_mod.plans(), "runs": runs, "storage": backups_mod.public_storage(), "files": backups_mod.list_files(),
            "recovery": backups_mod.RECOVERY}


@router.get("/backups/runs/{rid}")
def run_detail(rid: int, user: dict = Depends(require("admin"))):
    """Progress report of one backup run: state, time spent, percentage when known, the latest output, and the full log once finished."""
    r = db.one("SELECT * FROM backup_runs WHERE id=?", (rid,))
    if not r:
        raise HTTPException(404, "No such backup run")
    now = time.time()
    r["elapsed"] = int((r["finished"] or now) - r["started"])
    r["quiet_for"] = int(now - (r["updated"] or r["started"])) if r["status"] == "running" else 0
    r["files"] = json.loads(r["files"] or "[]") if isinstance(r.get("files"), str) else (r.get("files") or [])
    return r


@router.post("/backups/plans")
def plan_create(body: PlanIn, user: dict = Depends(require("admin"))):
    p = backups_mod.save_plan(body.model_dump())
    log(user, "backup_plan_create", p["name"], f"{p['type']} on {p['target']}")
    return p


@router.put("/backups/plans/{pid}")
def plan_update(pid: int, body: PlanIn, user: dict = Depends(require("admin"))):
    p = backups_mod.save_plan(body.model_dump(), pid)
    log(user, "backup_plan_update", p["name"])
    return p


@router.delete("/backups/plans/{pid}")
def plan_delete(pid: int, user: dict = Depends(require("admin"))):
    p = backups_mod.get_plan(pid)
    backups_mod.delete_plan(pid)
    log(user, "backup_plan_delete", p["name"])
    return {"ok": True}


@router.post("/backups/plans/{pid}/run")
def plan_run(pid: int, user: dict = Depends(require("admin"))):
    """A backup can take hours, so it runs as a background task (watch it under Jobs & tasks)."""
    p = backups_mod.get_plan(pid)
    return {"task_id": ops.submit("backup", p["target"], lambda lg: lg(backups_mod.run_plan(pid, user["username"], lg)["message"]), user["username"])}


@router.put("/backups/storage")
def storage_save(body: StorageIn, user: dict = Depends(require("admin"))):
    res = backups_mod.save_storage(body.model_dump())
    log(user, "backup_storage", "server")
    return res


@router.get("/backups/remote")
def backups_remote(user: dict = Depends(require("admin"))):
    try:
        return {"items": backups_mod.remote_backups()}
    except Exception:  # noqa: BLE001
        raise HTTPException(502, "Could not list the SFTP server; check its settings and host key (details are in the server log)")


class FileIn(BaseModel):
    folder: str = Field(pattern="^(plan|dev)[0-9]+$")
    name: str = Field(max_length=200)
    passphrase: str = Field("", max_length=200)


@router.get("/backups/file")
def file_download(folder: str, name: str, user: dict = Depends(require("admin"))):
    f = backups_mod.file_path(folder, name)
    log(user, "backup_download", name)
    return FileResponse(f, filename=name, media_type="application/octet-stream")


@router.post("/backups/file/verify")
def file_verify(body: FileIn, user: dict = Depends(require("admin"))):
    return backups_mod.verify(body.folder, body.name, body.passphrase)


@router.post("/backups/file/delete")
def file_delete(body: FileIn, user: dict = Depends(require("admin"))):
    backups_mod.delete_file(body.folder, body.name)
    log(user, "backup_delete", body.name)
    return {"ok": True}


class RestoreIn(FileIn):
    target: str = Field(max_length=500)
    device_id: int | None = None   # None = restore onto this server


@router.post("/backups/file/restore")
def file_restore(body: RestoreIn, user: dict = Depends(require("admin"))):
    """Extract an archive held on this server into a folder, on this server or on a computer with an agent."""
    log(user, "backup_restore", body.name, f"-> {body.target}")
    if body.device_id:
        return backups_mod.restore_to_device(body.device_id, body.folder, body.name, body.target, user["username"])
    return backups_mod.restore_here(body.folder, body.name, body.target, body.passphrase)


class DevicePathIn(BaseModel):
    device_id: int
    path: str = Field(max_length=500)
    target: str = Field(max_length=500)


@router.post("/backups/restore-on-device")
def restore_on_device(body: DevicePathIn, user: dict = Depends(require("admin"))):
    """Restore an archive that is stored on the computer itself (a local drive or share) back onto it."""
    log(user, "backup_restore", body.path, f"-> {body.target}")
    return backups_mod.restore_from_device_path(body.device_id, body.path, body.target, user["username"])


# --------------------------------------------------------------------------- certificates
@cert_router.get("")
def cert_list(user: dict = Depends(require("technician"))):
    return {"warn_days": certs.warn_days(), "items": certs.summary(), "last_check": db.get_setting("certs_last_check", 0)}


class WarnIn(BaseModel):
    warn_days: int = Field(30, ge=1, le=365)


@cert_router.put("/settings")
def cert_settings(body: WarnIn, user: dict = Depends(require("admin"))):
    db.set_setting("cert_warn_days", body.warn_days)
    return {"warn_days": body.warn_days}


@cert_router.post("/scan")
def cert_scan_all(user: dict = Depends(require("technician"))):
    tid = ops.submit("certs", "all devices", lambda lg: lg(f"{certs.check_all(lg)} devices checked"), user["username"])
    return {"task_id": tid}


@cert_router.post("/{dev_id}/scan")
def cert_scan(dev_id: int, user: dict = Depends(require("technician"))):
    d = dev_or_404(dev_id)
    return certs.check_device(dict(d))


@cert_router.post("/{dev_id}/renew")
def cert_renew(dev_id: int, user: dict = Depends(require("admin"))):
    d = dev_or_404(dev_id)
    log(user, "cert_renew", d["name"])
    return certs.renew(dict(d))


@cert_router.post("/renew-expiring")
def cert_renew_all(user: dict = Depends(require("admin"))):
    """Renew every device whose certificate is inside the warning window (runs as a background task)."""
    wd = certs.warn_days()
    targets = [d for d in certs.summary() if d["days_left"] is not None and d["days_left"] <= wd and d["status"] != "offline"
               and any(c.get("renewable") or c.get("port") == 5986 for c in d["certs"])]

    def work(lg):
        for t in targets:
            try:
                lg(f"{t['name']}: " + certs.renew(dict(db.one("SELECT * FROM devices WHERE id=?", (t["id"],))))["message"])
            except Exception as e:  # noqa: BLE001
                lg(f"{t['name']}: FAILED - {e}")
    log(user, "cert_renew_all", f"{len(targets)} devices")
    return {"task_id": ops.submit("certs", f"renew {len(targets)} devices", work, user["username"]), "count": len(targets)}


# --------------------------------------------------------------------------- terminal
class TermIn(BaseModel):
    command: str = Field(min_length=1, max_length=20000)
    device_ids: list[int] = Field(min_length=1, max_length=100)
    os_family: str


@term.post("/run")
def term_run(body: TermIn, user: dict = Depends(require("admin"))):
    log(user, "terminal_start", f"{len(body.device_ids)} devices ({body.os_family})", body.command[:1500])
    return {"job": serverops.start_terminal(body.command, body.device_ids, body.os_family, user["username"])}


@term.get("/jobs/{job_id}")
def term_job(job_id: str, user: dict = Depends(require("admin"))):
    return serverops.terminal_job(job_id)
