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

from . import actions, workflows, roles, config, db, deploy, hooks, live, logsetup, mobile, names, plugins, security, tlsgen, updater
from .config import FROZEN
from .deps import dev_or_404, log, now
from .security import current_user, require
from .version import __version__

router = APIRouter(prefix="/api", tags=["admin"])
HOST_OK = re.compile(r"^(\*|[A-Za-z0-9]([A-Za-z0-9.\-:]{0,253}[A-Za-z0-9])?|::)$")


# --------------------------------------------------------------------------- server configuration
def _running() -> dict:
    return {"host": config.HOST, "port": config.PORT, "session_hours": config.SESSION_HOURS, "workers": config.MAX_WORKERS,
            "allow_public_scan": config.ALLOW_PUBLIC_SCAN, "log_level": config.LOG_LEVEL, "tls_cert": config.TLS_CERT, "tls_key": config.TLS_KEY,
            "public_url": config.effective()["public_url"]["value"]}  # applied immediately, no restart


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
    public_url: str = Field("", max_length=200)


@router.put("/settings/server")
def save_server_settings(body: ServerIn, user: dict = Depends(require("admin"))):
    if not HOST_OK.match(body.host):
        raise HTTPException(400, "Host must be an IP address (e.g. 127.0.0.1, 0.0.0.0) or a host name")
    if bool(body.tls_cert) != bool(body.tls_key):
        raise HTTPException(400, "Provide both the TLS certificate and the private key, or neither")
    if body.public_url.strip():
        from .validate import server_url
        try:
            body.public_url = server_url(body.public_url)
        except ValueError as e:
            raise HTTPException(400, str(e))
    if body.tls_cert:
        try:
            ssl.create_default_context(ssl.Purpose.CLIENT_AUTH).load_cert_chain(body.tls_cert, body.tls_key)
        except (OSError, ssl.SSLError, ValueError):
            raise HTTPException(400, "The certificate and key could not be loaded (check the paths, the PEM format and that they match)")
    if body.port != config.PORT:  # catch "port already in use" now, not after the restart
        # probe by connecting to the loopback address, so nothing is ever bound to the network
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.settimeout(0.5)
            if probe.connect_ex(("127.0.0.1", body.port)) == 0:
                raise HTTPException(400, f"Port {body.port} is already in use on this host")
    eff = config.effective()
    values = body.model_dump()
    locked = [k for k in values if eff[k]["source"] == "env"]
    config.save_file_values({k: v for k, v in values.items() if k not in locked})
    log(user, "server_settings", "config.json", ", ".join(k for k in values if k not in locked))
    warn = []
    if body.host in ("0.0.0.0", "::", "*") and not body.tls_cert:
        warn.append("Listening on all interfaces without HTTPS. Add a certificate or put a TLS reverse proxy in front.")
    return {"ok": True, "locked_by_environment": locked, "warnings": warn, "restart_required": True}


class CertIn(BaseModel):
    names: list[str] = Field(max_length=25)
    days: int = Field(825, ge=1, le=825)


@router.get("/settings/server/certificate")
def cert_defaults(user: dict = Depends(require("admin"))):
    """Pre-filled values for the certificate generator: this computer's names and addresses."""
    return {"names": tlsgen.default_names(_lan_ips()), "days": 825, "current": {"tls_cert": config.TLS_CERT, "tls_key": config.TLS_KEY}}


@router.post("/settings/server/certificate")
def cert_generate(body: CertIn, user: dict = Depends(require("admin"))):
    """Create a self-signed certificate and key in the data folder. Nothing is switched on until the admin saves and restarts."""
    res = tlsgen.generate(body.names, body.days)
    log(user, "tls_certificate_generated", res["tls_cert"], ", ".join(res["names"]))
    return res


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


async def _plugin_call(pid: str, rest: str, request: Request, public: bool):
    """Dispatch to a route a plugin registered with api.route(). Role checks happen here, not in the plugin."""
    hit = plugins.find_route(pid, request.method, rest, public)
    if not hit:
        if public and pid in plugins.discover() and pid not in plugins.enabled_ids():
            # a device-side agent (e.g. the GPS reporter) calling a plugin that is switched off: 410 tells it to remove itself
            raise HTTPException(410, "This plugin is turned off")
        raise HTTPException(404, "Not found")
    handler, auth, params = hit
    user = None
    if auth != "public":
        user = current_user(request)
        if not security.rank_ok(user, auth, request):
            raise HTTPException(403, f"Requires {auth} role" if user["role"] in security.ROLES else "Your role does not include this privilege")
    body = None
    if request.method in ("POST", "PUT"):
        raw = await request.body()
        if len(raw) > 200_000:
            raise HTTPException(413, "Request too large")
        try:
            body = json.loads(raw) if raw else {}
        except ValueError:
            raise HTTPException(400, "Body must be JSON")
    ctx = {"user": user, "params": params, "query": dict(request.query_params), "body": body,
           "headers": request.headers, "ip": request.client.host if request.client else "?"}
    import asyncio
    out = await asyncio.to_thread(handler, ctx)
    if isinstance(out, plugins.Text):
        from fastapi.responses import PlainTextResponse
        return PlainTextResponse(str(out), headers={"Cache-Control": "no-store"})
    return out


@router.api_route("/x/{pid}/{rest:path}", methods=["GET", "POST", "PUT", "DELETE"], include_in_schema=False)
async def plugin_route(pid: str, rest: str, request: Request):
    return await _plugin_call(pid, rest, request, False)


@router.api_route("/pub/{pid}/{rest:path}", methods=["GET", "POST", "PUT", "DELETE"], include_in_schema=False)
async def plugin_public_route(pid: str, rest: str, request: Request):
    return await _plugin_call(pid, rest, request, True)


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


def _lan_ips() -> list[str]:
    """IPv4 addresses other machines could use to reach this server (no packets are sent)."""
    found: list[str] = []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))  # TEST-NET address: only selects the outgoing interface
            found.append(s.getsockname()[0])
    except OSError:
        pass
    try:
        found += [a[4][0] for a in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)]
    except OSError:
        pass
    out: list[str] = []
    for ip in found:
        if ip not in out and not ip.startswith(("127.", "169.254.", "0.")):
            out.append(ip)
    return out


def public_base() -> str:
    """The one address every link and command uses: the configured public address (a domain or IP), otherwise this
    server's own IP address and port. It never comes from the browser's Host header, so links are the same for everyone."""
    cfg = str(config.effective()["public_url"]["value"] or "").strip().rstrip("/")
    if cfg:
        return cfg
    scheme = "https" if (config.TLS_CERT and config.TLS_KEY) else "http"
    if config.HOST not in ("0.0.0.0", "::", "*", "") and config.HOST not in ("localhost",):
        host = config.HOST
    elif config.HOST in ("localhost",):
        host = "127.0.0.1"
    else:
        ips = _lan_ips()
        host = ips[0] if ips else "127.0.0.1"
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"{scheme}://{host}:{config.PORT}"


@router.get("/server/base")
def server_base(user: dict = Depends(current_user)):
    """The address links should use (see public_base)."""
    return {"base": public_base(), "configured": bool(config.effective()["public_url"]["value"])}


@router.get("/enroll/urls")
def enroll_urls(request: Request, user: dict = Depends(require("admin"))):
    """The address devices should use to reach this server. The first entry is the one to use; the rest are other addresses of this computer."""
    scheme = "https" if (config.TLS_CERT and config.TLS_KEY) else "http"
    urls: list[str] = [public_base()]
    for ip in _lan_ips():
        u = f"{scheme}://{ip}:{config.PORT}"
        if u not in urls:
            urls.append(u)
    loop = config.HOST in ("127.0.0.1", "localhost", "::1")
    return {"urls": urls, "base": urls[0], "listens_on_loopback": loop, "tls": scheme == "https", "port": config.PORT}


@router.delete("/enroll/token")
def enroll_disable(user: dict = Depends(require("admin"))):
    db.run("DELETE FROM settings WHERE key='enroll_token_hash'")
    log(user, "enroll_disabled")
    return {"ok": True}


class EnrollIn(BaseModel):
    token: str = Field(max_length=100)
    name: str = Field(min_length=1, max_length=100)
    os_family: Literal["windows", "linux", "macos"]
    tls_sha256: Optional[str] = Field(None, pattern=r"^[0-9A-Fa-f]{64}$")   # Windows: fingerprint of the WinRM certificate the script just created
    winrm_port: Optional[int] = Field(None, ge=1, le=65535)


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
    res = live.enroll(ip, body.name, body.os_family, (body.tls_sha256 or "").lower() or None, body.winrm_port)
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


class MobileLinkIn(BaseModel):
    server: str
    hours: int = Field(24, ge=1, le=168)


@router.post("/enroll/mobile-link")
def mobile_link(body: MobileLinkIn, user: dict = Depends(require("admin"))):
    """A link (and QR code) a phone opens to enrol itself. Valid for a limited time, usable by several phones, revocable."""
    from .validate import server_url
    try:
        server = server_url(body.server)
    except ValueError as e:
        raise HTTPException(400, str(e))
    tok = "mde_" + secrets.token_urlsafe(18)
    exp = time.time() + body.hours * 3600
    db.set_setting("mobile_enroll", {"hash": hashlib.sha256(tok.encode()).hexdigest(), "exp": exp, "uses": 0})
    log(user, "mobile_enroll_link", f"{body.hours}h")
    url = f"{server}/mobile#{tok}"
    import segno
    return {"url": url, "expires": exp, "qr": segno.make(url, error="m").svg_data_uri(scale=6, border=2, dark="#000", light="#fff")}


@router.delete("/enroll/mobile-link")
def mobile_link_revoke(user: dict = Depends(require("admin"))):
    db.set_setting("mobile_enroll", None)
    log(user, "mobile_enroll_revoked")
    return {"ok": True}


class MobileEnrollIn(BaseModel):
    token: str = Field(min_length=10, max_length=80)
    name: str = Field(min_length=1, max_length=80)
    platform: Literal["android", "ios"]


@router.post("/enroll/mobile")
def mobile_enroll(body: MobileEnrollIn, request: Request):
    """Public: a phone that opened the enrolment link registers itself and receives its own check-in token."""
    ip = request.client.host if request.client else "?"
    security.throttle_check("menroll:" + ip)
    cfg = db.get_setting("mobile_enroll") or {}
    ok = cfg and cfg.get("exp", 0) > time.time() and cfg.get("uses", 0) < 500 and \
        secrets.compare_digest(hashlib.sha256(body.token.encode()).hexdigest(), cfg.get("hash", ""))
    if not ok:
        security.throttle_fail("menroll:" + ip)
        raise HTTPException(403, "This enrolment link is invalid or has expired. Ask your administrator for a new one.")
    name = re.sub(r"[\x00-\x1f<>]", "", body.name).strip()[:80] or "Phone"
    tok, h = mobile.new_token()
    did = db.insert("devices", name=name, address=f"mobile-{secrets.token_hex(4)}", os_family=body.platform, protocol="mobile",
                    status="online", last_seen=time.time(), created=time.time(), mobile_token=h, tags="self-enrolled", role="workstation")
    cfg["uses"] = cfg.get("uses", 0) + 1
    db.set_setting("mobile_enroll", cfg)
    db.audit("self-enroll", "mobile_enrolled", name, body.platform, ip)
    hooks.emit("device.enrolled", {"device_id": did, "name": name, "os_family": body.platform})
    return {"device_id": did, "token": tok, "name": name}


def _mobile_device(request: Request) -> dict:
    ip = request.client.host if request.client else "?"
    security.throttle_check("mobile:" + ip)
    tok = request.headers.get("x-device-token", "")
    d = db.one("SELECT * FROM devices WHERE mobile_token=?", (mobile.hash_token(tok),)) if tok.startswith(mobile.TOKEN_PREFIX) else None
    if not d:
        security.throttle_fail("mobile:" + ip)
        raise HTTPException(401, "Invalid device token")
    return d


def _app_def(d: dict, app_id: int):
    row = db.one("SELECT m.*, p.name pname, p.version pversion, p.defs FROM mobile_apps m JOIN packages p ON p.id=m.package_id "
                 "WHERE m.id=? AND m.device_id=?", (app_id, d["id"]))
    return row, (json.loads(row["defs"]).get(d["os_family"]) if row else None)


@router.get("/mobile/apps")
def mobile_apps(request: Request):
    """The apps an administrator assigned to this phone (authenticated by the device token)."""
    d = _mobile_device(request)
    out = []
    for r in db.q("SELECT m.id, p.name, p.version, p.description, p.defs FROM mobile_apps m JOIN packages p ON p.id=m.package_id "
                  "WHERE m.device_id=? ORDER BY m.id DESC", (d["id"],)):
        spec = json.loads(r["defs"]).get(d["os_family"])
        if spec:
            out.append({"id": r["id"], "name": r["name"], "version": r["version"], "description": r["description"], "kind": spec["type"]})
    return {"apps": out}


@router.post("/mobile/apps/{app_id}/open")
def mobile_app_open(app_id: int, request: Request):
    """Returns the address the phone should open to install an assigned app (store page, link, or a one-time download)."""
    d = _mobile_device(request)
    row, spec = _app_def(d, app_id)
    if not row or not spec:
        raise HTTPException(404, "App not found")
    ip = request.client.host if request.client else ""
    proto = request.headers.get("x-forwarded-proto") or request.url.scheme
    base = f"{proto}://{request.headers.get('host', '')}"
    t = spec["type"]
    if t == "play":
        url = "https://play.google.com/store/apps/details?id=" + spec["name"]
    elif t == "appstore":
        url = "https://apps.apple.com/app/id" + str(spec["name"])
    elif t == "link":
        url = spec["url"]
    elif t == "apk":
        url = deploy.make_mobile_link(spec["file"], ip, base) if spec.get("file") else spec["url"]
    elif t == "ipa":
        if proto != "https":
            raise HTTPException(400, "iPhone and iPad only install apps over HTTPS. Ask your administrator to turn on HTTPS for ITCenteral.")
        from urllib.parse import quote
        url = "itms-services://?action=download-manifest&url=" + quote(deploy.make_manifest_link(spec, ip, base), safe="")
    else:
        raise HTTPException(400, "Unsupported app type")
    if row["run_id"]:
        db.run("UPDATE deployment_runs SET output=COALESCE(output,'') || ? WHERE id=?",
               (f"\nOpened on the device at {time.strftime('%Y-%m-%d %H:%M:%S')}.", row["run_id"]))
    return {"url": url, "kind": t}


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


# =========================================================================== roles
class RoleIn(BaseModel):
    name: str = Field(pattern=r"^[a-z][a-z0-9_-]{1,31}$")
    description: str = Field("", max_length=200)
    privs: list[str] = Field(default_factory=list, max_length=100)


def _role_row(r: dict) -> dict:
    r = dict(r)
    r["privs"] = [p for p in json.loads(r.get("privs") or "[]") if p in roles.PRIV_IDS]
    r["users"] = db.one("SELECT COUNT(*) n FROM users WHERE role=?", (r["name"],))["n"]
    return r


@router.get("/roles")
def list_roles(user: dict = Depends(require("admin"))):
    built = [{"name": n, "description": roles.RANK_DESC[lvl], "privs": sorted(roles.builtin_privs(n)), "builtin": True,
              "users": db.one("SELECT COUNT(*) n FROM users WHERE role=?", (n,))["n"]} for n, lvl in roles.BUILTIN.items()]
    return {"roles": built + [_role_row(r) for r in db.q("SELECT * FROM roles ORDER BY name")],
            "privileges": [{"id": i, "label": l, "group": g} for i, l, g, _ in roles.PRIVS]}


def _clean_privs(actor: dict, privs: list[str]) -> list[str]:
    bad = [p for p in privs if p not in roles.PRIV_IDS]
    if bad:
        raise HTTPException(400, "Unknown privilege: " + bad[0])
    if not set(privs) <= roles.privs_of(actor["role"]):
        raise HTTPException(403, "You cannot give a role privileges that you do not have yourself")
    return sorted(set(privs))


@router.post("/roles")
def create_role(body: RoleIn, user: dict = Depends(require("admin"))):
    if body.name in roles.BUILTIN or db.one("SELECT 1 FROM roles WHERE name=?", (body.name,)):
        raise HTTPException(409, "A role with that name exists")
    rid = db.insert("roles", name=body.name, description=body.description, privs=json.dumps(_clean_privs(user, body.privs)),
                    created=time.time(), created_by=user["username"])
    db.audit(user["username"], "role_create", body.name, ",".join(body.privs)[:500], user.get("ip", ""))
    return {"id": rid}


@router.put("/roles/{rid}")
def edit_role(rid: int, body: RoleIn, user: dict = Depends(require("admin"))):
    r = db.one("SELECT * FROM roles WHERE id=?", (rid,))
    if not r:
        raise HTTPException(404, "Not found")
    if body.name != r["name"]:
        raise HTTPException(400, "A role cannot be renamed; create a new one and move the users")
    if user["role"] == r["name"]:
        raise HTTPException(400, "You cannot change the role you are signed in with")
    db.update("roles", rid, description=body.description, privs=json.dumps(_clean_privs(user, body.privs)))
    db.audit(user["username"], "role_edit", r["name"], ",".join(body.privs)[:500], user.get("ip", ""))
    return {"ok": True}


@router.delete("/roles/{rid}")
def delete_role(rid: int, user: dict = Depends(require("admin"))):
    r = db.one("SELECT * FROM roles WHERE id=?", (rid,))
    if not r:
        raise HTTPException(404, "Not found")
    if db.one("SELECT 1 FROM users WHERE role=?", (r["name"],)):
        raise HTTPException(409, "Move the users with this role to another role first")
    db.run("DELETE FROM roles WHERE id=?", (rid,))
    db.audit(user["username"], "role_delete", r["name"], "", user.get("ip", ""))
    return {"ok": True}


# =========================================================================== workflows
class WorkflowIn(BaseModel):
    name: str = Field(max_length=80)
    description: str = Field("", max_length=300)
    trigger: Literal["manual", "schedule", "event"] = "manual"
    schedule_minutes: int = Field(0, ge=0, le=525600)
    schedule_days: list[int] = Field(default_factory=list, max_length=7)
    schedule_time: str = Field("", max_length=5)
    event: str = Field("", max_length=60)
    enabled: bool = True
    steps: list[dict] = Field(default_factory=list, max_length=workflows.MAX_STEPS)


class AnswerIn(BaseModel):
    note: str = Field("", max_length=200)


def _wf(r: dict) -> dict:
    r = dict(r)
    r["steps"] = json.loads(r.get("steps") or "[]")
    last = db.one("SELECT id, status, started, finished FROM workflow_runs WHERE workflow_id=? ORDER BY id DESC LIMIT 1", (r["id"],))
    r["last"] = last
    return r


@router.get("/workflows/meta")
def workflow_meta(user: dict = Depends(require("technician"))):
    return {"steps": workflows.STEP_TYPES, "triggers": workflows.TRIGGERS,
            "events": {k: v for k, v in hooks.EVENTS.items() if not k.startswith(workflows.NO_TRIGGER)},
            "actions": [{"id": a["id"], "title": a["title"], "params": a["params"], "role": a["role"]} for a in
                        ({"id": k, "title": v["title"], "role": v["role"], "params": v["params"]} for k, v in actions.ACTIONS.items())]}


@router.get("/workflows")
def list_workflows(user: dict = Depends(require("technician"))):
    return [_wf(r) for r in db.q("SELECT * FROM workflows ORDER BY name")]


@router.get("/workflows/runs")
def list_runs(workflow_id: int = 0, user: dict = Depends(require("technician"))):
    sql, args = "SELECT id,workflow_id,workflow_name,status,trigger,started,finished,started_by,waiting_for,step_index,steps_state FROM workflow_runs", []
    if workflow_id:
        sql += " WHERE workflow_id=?"; args.append(workflow_id)
    return db.q(sql + " ORDER BY id DESC LIMIT 100", args)


@router.get("/workflows/runs/{rid}")
def get_run(rid: int, user: dict = Depends(require("technician"))):
    r = db.one("SELECT * FROM workflow_runs WHERE id=?", (rid,))
    if not r:
        raise HTTPException(404, "Not found")
    return r


@router.delete("/workflows/runs")
def clear_runs(workflow_id: int = 0, user: dict = Depends(require("admin"))):
    n = workflows.clear_runs(workflow_id)
    log(user, "workflow_runs_clear", str(workflow_id or "all"), str(n))
    return {"removed": n}


@router.delete("/workflows/runs/{rid}")
def delete_run(rid: int, user: dict = Depends(require("admin"))):
    workflows.delete_run(rid)
    return {"ok": True}


@router.post("/workflows/runs/{rid}/rerun")
def rerun(rid: int, user: dict = Depends(require("technician"))):
    r = db.one("SELECT workflow_id FROM workflow_runs WHERE id=?", (rid,))
    if not r:
        raise HTTPException(404, "Not found")
    return {"run_id": workflows.start(r["workflow_id"], "manual", user["username"], {})}


@router.post("/workflows/runs/{rid}/approve")
def approve_run(rid: int, body: AnswerIn, user: dict = Depends(require("technician"))):
    workflows.answer(rid, True, user["username"], body.note)
    db.audit(user["username"], "workflow_approve", str(rid), body.note[:200], user.get("ip", ""))
    return {"ok": True}


@router.post("/workflows/runs/{rid}/reject")
def reject_run(rid: int, body: AnswerIn, user: dict = Depends(require("technician"))):
    workflows.answer(rid, False, user["username"], body.note)
    db.audit(user["username"], "workflow_reject", str(rid), body.note[:200], user.get("ip", ""))
    return {"ok": True}


@router.post("/workflows/runs/{rid}/cancel")
def cancel_run(rid: int, user: dict = Depends(require("technician"))):
    workflows.cancel(rid, user["username"])
    db.audit(user["username"], "workflow_cancel", str(rid), "", user.get("ip", ""))
    return {"ok": True}


@router.post("/workflows")
def create_workflow(body: WorkflowIn, user: dict = Depends(require("admin"))):
    vals = workflows.clean(body.model_dump(), user)
    wid = db.insert("workflows", created=time.time(), updated=time.time(), created_by=user["username"], **vals)
    db.audit(user["username"], "workflow_create", vals["name"], vals["trigger"], user.get("ip", ""))
    return {"id": wid}


@router.put("/workflows/{wid}")
def edit_workflow(wid: int, body: WorkflowIn, user: dict = Depends(require("admin"))):
    if not db.one("SELECT 1 FROM workflows WHERE id=?", (wid,)):
        raise HTTPException(404, "Not found")
    vals = workflows.clean(body.model_dump(), user)
    db.update("workflows", wid, updated=time.time(), **vals)
    db.audit(user["username"], "workflow_edit", vals["name"], vals["trigger"], user.get("ip", ""))
    return {"ok": True}


@router.delete("/workflows/{wid}")
def delete_workflow(wid: int, user: dict = Depends(require("admin"))):
    w = db.one("SELECT name FROM workflows WHERE id=?", (wid,))
    if not w:
        raise HTTPException(404, "Not found")
    for r in db.q("SELECT id FROM workflow_runs WHERE workflow_id=? AND status IN ('running','waiting')", (wid,)):
        workflows.cancel(r["id"], user["username"])
    db.run("DELETE FROM workflows WHERE id=?", (wid,))
    db.audit(user["username"], "workflow_delete", w["name"], "", user.get("ip", ""))
    return {"ok": True}


@router.post("/workflows/{wid}/run")
def run_workflow(wid: int, user: dict = Depends(require("technician"))):
    rid = workflows.start(wid, "manual", user["username"], {})
    db.audit(user["username"], "workflow_run", str(wid), "", user.get("ip", ""))
    return {"run_id": rid}


@router.put("/workflows/{wid}/toggle")
def toggle_workflow(wid: int, user: dict = Depends(require("admin"))):
    w = db.one("SELECT * FROM workflows WHERE id=?", (wid,))
    if not w:
        raise HTTPException(404, "Not found")
    db.update("workflows", wid, enabled=0 if w["enabled"] else 1)
    return {"enabled": not w["enabled"]}
