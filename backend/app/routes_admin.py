"""Administration: server settings, logs, webhooks, plugins, live discovery, enrolment and mobile (Android/iOS) devices."""
import hashlib
import json
import re
import secrets
import socket
import ssl
import time
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from . import config, db, hooks, live, logsetup, mobile, names, plugins, security, updater
from .config import FROZEN
from .deps import dev_or_404, log, now
from .security import current_user, require
from .version import __version__

router = APIRouter(prefix="/api", tags=["admin"])
HOST_OK = re.compile(r"^(\*|[A-Za-z0-9]([A-Za-z0-9.\-:]{0,253}[A-Za-z0-9])?|::)$")


# --------------------------------------------------------------------------- server configuration
def _running() -> dict:
    return {"host": config.HOST, "port": config.PORT, "session_hours": config.SESSION_HOURS, "workers": config.MAX_WORKERS,
            "allow_public_scan": config.ALLOW_PUBLIC_SCAN, "log_level": config.LOG_LEVEL, "tls_cert": config.TLS_CERT, "tls_key": config.TLS_KEY}


@router.get("/settings/server")
def server_settings(user: dict = Depends(require("admin"))):
    eff, run = config.effective(), _running()
    items = {k: {"value": v["value"], "source": v["source"], "env": v["env"], "default": config.EDITABLE[k][1], "running": run[k]}
             for k, v in eff.items()}
    return {"items": items, "restart_required": any(items[k]["value"] != items[k]["running"] for k in items),
            "can_restart": not FROZEN, "data_dir": str(config.DATA_DIR), "config_file": str(config.CONFIG_FILE),
            "log_file": str(logsetup.LOG_FILE), "version": __version__, "mode": updater.install_mode(),
            "tls_active": bool(config.TLS_CERT and config.TLS_KEY)}


class ServerIn(BaseModel):
    host: str = Field(max_length=253)
    port: int = Field(ge=1, le=65535)
    session_hours: int = Field(ge=1, le=720)
    workers: int = Field(ge=1, le=128)
    allow_public_scan: bool = False
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    tls_cert: str = Field("", max_length=500)
    tls_key: str = Field("", max_length=500)


@router.put("/settings/server")
def save_server_settings(body: ServerIn, user: dict = Depends(require("admin"))):
    if not HOST_OK.match(body.host):
        raise HTTPException(400, "Host must be an IP address (e.g. 127.0.0.1, 0.0.0.0) or a host name")
    if bool(body.tls_cert) != bool(body.tls_key):
        raise HTTPException(400, "Provide both the TLS certificate and the private key, or neither")
    if body.tls_cert:
        try:
            ssl.create_default_context(ssl.Purpose.CLIENT_AUTH).load_cert_chain(body.tls_cert, body.tls_key)
        except (OSError, ssl.SSLError, ValueError):
            raise HTTPException(400, "The certificate and key could not be loaded (check the paths, the PEM format and that they match)")
    if body.port != config.PORT:  # catch "port already in use" now, not after the restart
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1" if body.host in ("localhost", "::") else (body.host if re.match(r"^\d+\.\d+\.\d+\.\d+$", body.host) else "0.0.0.0"), body.port))
            except OSError:
                raise HTTPException(400, f"Port {body.port} is already in use or not allowed on this host")
    eff = config.effective()
    values = body.model_dump()
    locked = [k for k in values if eff[k]["source"] == "env"]
    config.save_file_values({k: v for k, v in values.items() if k not in locked})
    log(user, "server_settings", "config.json", ", ".join(k for k in values if k not in locked))
    warn = []
    if body.host in ("0.0.0.0", "::", "*") and not body.tls_cert:
        warn.append("Listening on all interfaces without HTTPS. Add a certificate or put a TLS reverse proxy in front.")
    return {"ok": True, "locked_by_environment": locked, "warnings": warn, "restart_required": True}


@router.post("/settings/server/restart")
def restart_server(user: dict = Depends(require("admin"))):
    if FROZEN:
        raise HTTPException(409, "Packaged installs cannot restart themselves here. Close and reopen the application (or restart the service).")
    log(user, "server_restart")
    updater.schedule_restart()
    return {"restarting": True}


@router.get("/logs")
def get_logs(lines: int = 300, q: str = "", level: str = "", user: dict = Depends(require("admin"))):
    return {"file": str(logsetup.LOG_FILE), "lines": logsetup.tail(lines, q[:100], level[:10])}


# --------------------------------------------------------------------------- hooks / webhooks
@router.get("/hooks/events")
def hook_events(user: dict = Depends(require("admin"))):
    return hooks.EVENTS


@router.get("/hooks/log")
def hook_log(user: dict = Depends(require("admin"))):
    return db.q("SELECT * FROM hook_log ORDER BY id DESC LIMIT 100")


@router.get("/events")
def events(since: int = 0, user: dict = Depends(current_user)):
    """Live feed: the web UI polls this every few seconds (`since` = last id it has seen)."""
    return hooks.events_since(since)


class WebhookIn(BaseModel):
    name: str = Field(min_length=1, max_length=60)
    url: str = Field(max_length=500)
    secret: Optional[str] = Field(None, max_length=200)
    events: str = Field("*", max_length=500)
    enabled: bool = True


def _wh_row(h: dict) -> dict:
    return {"id": h["id"], "name": h["name"], "url": h["url"], "events": h["events"], "enabled": bool(h["enabled"]),
            "has_secret": bool(h["secret"]), "last_status": h["last_status"], "last_fired": h["last_fired"]}


@router.get("/webhooks")
def list_webhooks(user: dict = Depends(require("admin"))):
    return [_wh_row(h) for h in db.q("SELECT * FROM webhooks ORDER BY name")]


def _wh_validate(body: WebhookIn) -> str:
    try:
        hooks.validate_url(body.url)
    except ValueError as e:
        raise HTTPException(400, str(e))
    evs = [x.strip() for x in body.events.split(",") if x.strip()] or ["*"]
    bad = [x for x in evs if x != "*" and x not in hooks.EVENTS]
    if bad:
        raise HTTPException(400, f"Unknown event(s): {', '.join(bad)}")
    return ",".join(evs)


@router.post("/webhooks")
def add_webhook(body: WebhookIn, user: dict = Depends(require("admin"))):
    evs = _wh_validate(body)
    wid = db.insert("webhooks", name=body.name, url=body.url, secret=security.seal({"s": body.secret}) if body.secret else None,
                    events=evs, enabled=int(body.enabled), created=now())
    log(user, "webhook_create", body.name)
    return {"id": wid}


@router.put("/webhooks/{wid}")
def edit_webhook(wid: int, body: WebhookIn, user: dict = Depends(require("admin"))):
    evs = _wh_validate(body)
    vals = dict(name=body.name, url=body.url, events=evs, enabled=int(body.enabled))
    if body.secret:
        vals["secret"] = security.seal({"s": body.secret})
    db.update("webhooks", wid, **vals)
    log(user, "webhook_edit", body.name)
    return {"ok": True}


@router.delete("/webhooks/{wid}")
def del_webhook(wid: int, user: dict = Depends(require("admin"))):
    db.run("DELETE FROM webhooks WHERE id=?", (wid,))
    log(user, "webhook_delete", str(wid))
    return {"ok": True}


@router.post("/webhooks/{wid}/test")
def test_webhook(wid: int, user: dict = Depends(require("admin"))):
    h = db.one("SELECT * FROM webhooks WHERE id=?", (wid,))
    if not h:
        raise HTTPException(404, "Webhook not found")
    hooks._deliver(h, "test.ping", {"message": "ITCenteral webhook test", "by": user["username"]})
    return {"status": db.one("SELECT last_status FROM webhooks WHERE id=?", (wid,))["last_status"]}


# --------------------------------------------------------------------------- plugins
@router.get("/plugins")
def list_plugins(user: dict = Depends(require("admin"))):
    return {"plugins": plugins.listing(), "allow_python": plugins.python_allowed(), "dir": str(config.PLUGIN_DIR)}


@router.get("/plugins/active")
def active_plugins(user: dict = Depends(current_user)):
    return plugins.active_ui()


class EnableIn(BaseModel):
    enabled: bool


@router.put("/plugins/{pid}/enabled")
def enable_plugin(pid: str, body: EnableIn, user: dict = Depends(require("admin"))):
    plugins.set_enabled(pid, body.enabled)
    log(user, "plugin_enable" if body.enabled else "plugin_disable", pid)
    return {"ok": True}


class PyAllowIn(BaseModel):
    allow: bool


@router.put("/plugins/allow-python")
def allow_python(body: PyAllowIn, user: dict = Depends(require("admin"))):
    db.set_setting("plugins_allow_python", body.allow)
    plugins.reload_python()
    log(user, "plugins_allow_python", str(body.allow))
    return {"ok": True}


class InstallIn(BaseModel):
    zip_base64: str = Field(max_length=4_000_000)


@router.post("/plugins/install")
def install_plugin(body: InstallIn, user: dict = Depends(require("admin"))):
    pid = plugins.install_zip(body.zip_base64)
    log(user, "plugin_install", pid)
    hooks.emit("plugin.changed", {"id": pid, "installed": True})
    return {"id": pid}


@router.delete("/plugins/{pid}")
def remove_plugin(pid: str, user: dict = Depends(require("admin"))):
    import shutil
    p = plugins.discover().get(pid)
    if not p or p["origin"] != "user":
        raise HTTPException(400, "Only plugins installed in the data folder can be removed here")
    plugins.set_enabled(pid, False)
    shutil.rmtree(p["dir"], ignore_errors=True)
    log(user, "plugin_remove", pid)
    return {"ok": True}


assets_router = APIRouter()


@assets_router.get("/plugin-assets/{pid}/{rel:path}", include_in_schema=False)
def plugin_asset(pid: str, rel: str):
    f = plugins.asset_path(pid, rel)
    if not f:
        raise HTTPException(404, "Not found")
    return FileResponse(f, headers={"Cache-Control": "no-cache"})


# --------------------------------------------------------------------------- live discovery / enrolment
@router.get("/live")
def live_get(user: dict = Depends(require("technician"))):
    cfg = live.config()
    return {"config": cfg, "status": live.status(), "auto_ranges": live.auto_ranges(),
            "enroll": {"enabled": bool(db.get_setting("enroll_token_hash"))}}


class LiveIn(BaseModel):
    enabled: bool = False
    interval_s: int = Field(120, ge=30, le=86400)
    ranges: list[str] = Field(default_factory=list, max_length=20)
    auto_add: bool = False
    cred_unix: Optional[int] = None
    cred_windows: Optional[int] = None


@router.put("/live")
def live_put(body: LiveIn, user: dict = Depends(require("admin"))):
    from . import network
    for r in body.ranges:
        network.parse_scope(r)
    if body.auto_add and not (body.cred_unix or body.cred_windows):
        raise HTTPException(400, "Pick at least one credential to use for automatically added devices")
    for cid in (body.cred_unix, body.cred_windows):
        if cid and not db.one("SELECT 1 FROM credentials WHERE id=?", (cid,)):
            raise HTTPException(400, "Credential not found")
    db.set_setting("live_discovery", body.model_dump())
    log(user, "live_discovery", "on" if body.enabled else "off", f"auto_add={body.auto_add}")
    return {"ok": True}


@router.post("/live/run")
def live_run(user: dict = Depends(require("technician"))):
    from . import ops
    log(user, "live_run")
    return {"task_id": ops.submit("live_discovery", "network", lambda lg: (live.tick(force=True), lg(f"Found {live.status()['found']} host(s) in {', '.join(live.status()['ranges']) or 'no ranges'}"))[-1], user["username"])}


@router.post("/enroll/token")
def enroll_token(user: dict = Depends(require("admin"))):
    tok = "enr_" + secrets.token_urlsafe(24)
    db.set_setting("enroll_token_hash", hashlib.sha256(tok.encode()).hexdigest())
    log(user, "enroll_token_rotate")
    return {"token": tok}


@router.delete("/enroll/token")
def enroll_disable(user: dict = Depends(require("admin"))):
    db.run("DELETE FROM settings WHERE key='enroll_token_hash'")
    log(user, "enroll_disabled")
    return {"ok": True}


class EnrollIn(BaseModel):
    token: str = Field(max_length=100)
    name: str = Field(min_length=1, max_length=100)
    os_family: Literal["windows", "linux", "macos"]


@router.post("/enroll")
def enroll(body: EnrollIn, request: Request):
    ip = request.client.host if request.client else "?"
    security.throttle_check("enroll:" + ip)
    want = db.get_setting("enroll_token_hash")
    if not want or not secrets.compare_digest(hashlib.sha256(body.token.encode()).hexdigest(), want):
        security.throttle_fail("enroll:" + ip)
        raise HTTPException(403, "Invalid enrolment token")
    if not re.match(r"^\d+\.\d+\.\d+\.\d+$", ip):
        raise HTTPException(400, "Enrolment needs an IPv4 source address")
    res = live.enroll(ip, body.name, body.os_family)
    db.audit("enroll", "device_enroll", body.name, ip, ip)
    return res


# --------------------------------------------------------------------------- mobile (Android / iOS)
class MobileSettings(BaseModel):
    min_ios: int = Field(17, ge=1, le=99)
    min_android: int = Field(13, ge=1, le=99)
    patch_days: int = Field(90, ge=7, le=730)


@router.get("/settings/mobile")
def mobile_settings(user: dict = Depends(current_user)):
    return {"min_ios": int(db.get_setting("mobile_min_ios", 17)), "min_android": int(db.get_setting("mobile_min_android", 13)),
            "patch_days": int(db.get_setting("mobile_patch_days", 90))}


@router.put("/settings/mobile")
def save_mobile_settings(body: MobileSettings, user: dict = Depends(require("admin"))):
    db.set_setting("mobile_min_ios", body.min_ios)
    db.set_setting("mobile_min_android", body.min_android)
    db.set_setting("mobile_patch_days", body.patch_days)
    log(user, "mobile_settings")
    return {"ok": True}


@router.post("/devices/{dev_id}/mobile-token")
def mobile_token(dev_id: int, user: dict = Depends(require("technician"))):
    d = dev_or_404(dev_id)
    if d["os_family"] not in mobile.MOBILE_FAMILIES:
        raise HTTPException(400, "Only Android and iOS devices use check-in tokens")
    tok, h = mobile.new_token()
    db.update("devices", dev_id, mobile_token=h)
    log(user, "mobile_token", d["name"])
    return {"token": tok, "note": "Shown once. Configure it in your MDM/script as the X-Device-Token header."}


def _evaluate_mobile(d: dict) -> None:
    from . import compliance
    d = dev_or_404(d["id"])
    compliance.store(d["id"], compliance.evaluate(d))
    hooks.emit("scan.completed", {"device_id": d["id"], "name": d["name"], "kind": "mobile"})


@router.put("/devices/{dev_id}/posture")
def set_posture(dev_id: int, body: mobile.Posture, user: dict = Depends(require("technician"))):
    d = dev_or_404(dev_id)
    if d["os_family"] not in mobile.MOBILE_FAMILIES:
        raise HTTPException(400, "Posture can only be edited for Android and iOS devices")
    mobile.apply_posture(d, body)
    _evaluate_mobile(d)
    log(user, "posture_edit", d["name"])
    return {"ok": True}


@router.post("/mobile/checkin")
def mobile_checkin(body: mobile.Posture, request: Request):
    """Called by the phone's MDM/EMM export, a managed-config app or a script. Authenticated by the device token."""
    ip = request.client.host if request.client else "?"
    security.throttle_check("mobile:" + ip)
    tok = request.headers.get("x-device-token", "")
    d = db.one("SELECT * FROM devices WHERE mobile_token=?", (mobile.hash_token(tok),)) if tok.startswith(mobile.TOKEN_PREFIX) else None
    if not d:
        security.throttle_fail("mobile:" + ip)
        raise HTTPException(401, "Invalid device token")
    mobile.apply_posture(d, body)
    _evaluate_mobile(d)
    return {"ok": True, "checked": time.time()}
