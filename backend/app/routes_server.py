"""Server management API: health, uptime, backups, certificates and the multi-device terminal (all admin-only)."""
import time

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from . import certs, db, ops, serverops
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


class RemoteIn(BaseModel):
    enabled: bool = False
    host: str = ""
    port: int = Field(22, ge=1, le=65535)
    credential_id: int | None = None
    path: str = ""


class PolicyIn(BaseModel):
    enabled: bool = False
    interval_hours: int = Field(24, ge=1, le=2160)
    time: str = Field("", max_length=5)
    local_dir: str = Field("", max_length=500)
    keep_last: int = Field(7, ge=0, le=1000)
    keep_days: int = Field(30, ge=0, le=3650)
    local_enabled: bool = True
    os_target: str = Field("", max_length=300)
    days: list[int] = Field(default_factory=list, max_length=7)
    scope: str = Field("custom", pattern="^(full|custom)$")
    items: list[str] = Field(default_factory=list, max_length=12)
    passphrase: str = Field("", max_length=200)
    clear_passphrase: bool = False
    remote: RemoteIn = RemoteIn()


@router.get("/backups")
def backups(user: dict = Depends(require("admin"))):
    return {"policy": serverops.public_policy(), "items": serverops.list_backups(), "pending": serverops.pending_restore()}


@router.put("/backups/policy")
def backup_policy(body: PolicyIn, user: dict = Depends(require("admin"))):
    res = serverops.save_policy(body.model_dump())
    log(user, "backup_policy", "server", f"enabled={res['enabled']} keep_last={res['keep_last']} keep_days={res['keep_days']}")
    return res


@router.post("/backups/run")
def backup_run(user: dict = Depends(require("admin"))):
    """A backup of the whole operating system can take hours, so it runs as a background task (watch it under Jobs & tasks)."""
    pol = serverops.policy()
    if "system" in serverops.selected_items(pol):
        return {"task_id": ops.submit("backup", "server backup", lambda lg: lg(serverops.run_backup(user["username"], lg)["message"]), user["username"])}
    return serverops.run_backup(user["username"])


@router.get("/backups/remote")
def backups_remote(user: dict = Depends(require("admin"))):
    try:
        return {"items": serverops.remote_backups()}
    except Exception:  # noqa: BLE001
        raise HTTPException(502, "Could not list the SFTP server; check its settings and host key (details are in the server log)")


@router.get("/backups/{name}")
def backup_download(name: str, user: dict = Depends(require("admin"))):
    f = serverops.backup_path(name)
    log(user, "backup_download", name)
    return FileResponse(f, filename=name, media_type="application/octet-stream")


class VerifyIn(BaseModel):
    passphrase: str = Field("", max_length=200)


@router.post("/backups/{name}/verify")
def backup_verify(name: str, body: VerifyIn, user: dict = Depends(require("admin"))):
    return serverops.verify(name, body.passphrase)


class RestoreIn(BaseModel):
    items: list[str] = Field(min_length=1, max_length=12)
    passphrase: str = Field("", max_length=200)


@router.post("/backups/{name}/restore")
def backup_restore(name: str, body: RestoreIn, user: dict = Depends(require("admin"))):
    """Stage a restore. Nothing changes until the server restarts; then the replaced files are kept in a restore-previous folder."""
    res = serverops.stage_restore(name, body.items, body.passphrase)
    log(user, "backup_restore_staged", name, ",".join(res["items"]))
    return res


@router.delete("/backups/restore")
def backup_restore_cancel(user: dict = Depends(require("admin"))):
    serverops.cancel_restore()
    return {"ok": True}


@router.delete("/backups/{name}")
def backup_delete(name: str, user: dict = Depends(require("admin"))):
    serverops.delete_backup(name)
    log(user, "backup_delete", name)
    return {"ok": True}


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
