"""ITCenteral API + static UI."""
import csv
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import logging
import secrets
import socket
import time
from contextlib import asynccontextmanager
from typing import Literal, Optional

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, StreamingResponse
from pydantic import BaseModel, Field, field_validator

from . import (workflows, roles, actions, ad, collectors, compliance, connectors, db, deploy, hooks, live, logsetup, mfa, mobile, names, network, ops,
               plugins, routes_account, routes_admin, routes_docs, routes_server, serverops, security, updater, vulns)
from .config import APP_NAME, DATA_DIR, FRONTEND_DIR, HOST, PORT, TLS_CERT, TLS_KEY
from .deps import dev_or_404, log, now
from .errors import UserError, diagnose, public_message
from .validate import valid_email
from . import kb_seed
from .security import current_user, require
from .version import __version__

logsetup.setup()
logger = logging.getLogger("itcenteral")
SETUP_TOKEN = os.getenv("ITCENTERAL_SETUP_TOKEN") or secrets.token_urlsafe(18)
HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.\-:]{0,253}[A-Za-z0-9])?$")


@asynccontextmanager
async def lifespan(app: FastAPI):
    try:
        serverops.apply_pending_restore()  # a restore chosen on the Server page replaces files before the database is opened
    except Exception:  # noqa: BLE001
        logger.exception("Could not apply the staged restore")
    db.init()
    kb_seed.seed_once()
    workflows.init()
    serverops.init()
    try:
        routes_docs.migrate_editors()
    except Exception:  # noqa: BLE001 - a failed tidy-up must never stop the server from starting
        logger.exception("Could not convert old documentation pages")
    plugins.reload_python()
    ops.start_scheduler()
    if not db.one("SELECT 1 FROM users LIMIT 1"):
        print(f"\n{APP_NAME} first-run setup token: {SETUP_TOKEN}\nOpen http://{HOST}:{PORT} and create the admin account.\n", flush=True)
    yield


app = FastAPI(title=APP_NAME, version=__version__, lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.include_router(routes_account.router)
app.include_router(routes_admin.router)
app.include_router(routes_server.router)
app.include_router(routes_server.cert_router)
app.include_router(routes_server.term)
app.include_router(routes_docs.pub_router)  # anonymous, read-only: published documentation
app.include_router(routes_admin.assets_router)  # /plugin-assets/... (no /api prefix)
app.include_router(routes_docs.router)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    img = "'self' data:" + (" https://tile.openstreetmap.org" if "gps" in plugins.enabled_ids() else "")  # map tiles, only while the GPS plugin is on
    resp.headers["Content-Security-Policy"] = (f"default-src 'self'; img-src {img}; style-src 'self' 'unsafe-inline'; "
                                               "script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
    if request.url.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


@app.exception_handler(ValueError)
async def value_error(_, e: ValueError):
    if isinstance(e, UserError):  # our own validation message, written for users
        return JSONResponse({"detail": public_message(e)}, status_code=400)
    logger.warning("Unexpected ValueError: %r", e)  # a library error: never echo it to the client
    return JSONResponse({"detail": "Invalid request"}, status_code=400)


@app.exception_handler(connectors.ConnectError)
async def connect_error(_, e):
    # 424 (the device, not this server, failed): a 502 here was easily mistaken for a broken reverse proxy
    return JSONResponse({"detail": public_message(e)}, status_code=424)


@app.exception_handler(ad.ADError)
async def ad_error(_, e):
    return JSONResponse({"detail": public_message(e)}, status_code=400 if isinstance(e, ad.ADInputError) else 502)


@app.exception_handler(updater.UpdateError)
async def update_error(_, e):
    return JSONResponse({"detail": public_message(e)}, status_code=409)


@app.exception_handler(Exception)
async def unhandled(request: Request, e: Exception):
    """Never leak internals: log the traceback under a short reference and return that reference."""
    d = diagnose(e, f"{request.method} {request.url.path}")
    return JSONResponse({"detail": f"Internal error (reference {d['ref']}). Administrators can find the details under Settings > Logs.",
                         "ref": d["ref"]}, status_code=500)


def pub_device(d: dict, full: bool = False) -> dict:
    info = json.loads(d.get("info") or "{}")
    out = {k: d[k] for k in ("id", "name", "address", "os_family", "protocol", "port", "credential_id", "tags", "role", "host_key",
                             "allow_insecure_tls", "tls_pin", "use_sudo", "status", "last_seen", "last_scan", "notes", "managed_by")}
    out["mobile"] = d["os_family"] in mobile.MOBILE_FAMILIES
    err = None
    if d.get("last_error"):
        try:
            err = {**json.loads(d["last_error"]), "at": d.get("last_error_at")}
        except ValueError:
            err = None
    out["last_error"] = err
    mac = info.get("mac") or d.get("asset_mac") or ""
    out["summary"] = {"os_name": info.get("os_name", ""), "model": info.get("model", ""), "serial": info.get("serial", ""),
                      "uptime_s": info.get("uptime_s"), "hostname": names.short_name(info.get("hostname", "")), "mac": mac,
                      "ip": next((ip for n in info.get("nics", []) for ip in (n.get("ips") or []) if ip and ":" not in ip), "")}
    for k in ("crit", "high", "open_findings", "cpass", "cfail"):
        if k in d:
            out[k] = d[k]
    if full:
        out["info"], out["security"] = info, json.loads(d.get("security") or "{}")
    return out


# =========================================================================== auth / setup
class SetupIn(BaseModel):
    token: str
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.\-]+$")
    password: str


class LoginIn(BaseModel):
    username: str
    password: str


class MfaLoginIn(BaseModel):
    mfa_token: str
    code: str = Field(min_length=6, max_length=20)


@app.get("/api/setup/status")
def setup_status():
    return {"needed": not db.one("SELECT 1 FROM users LIMIT 1"), "version": __version__}


@app.post("/api/setup")
def setup(body: SetupIn, request: Request):
    if db.one("SELECT 1 FROM users LIMIT 1"):
        raise HTTPException(409, "Already configured")
    ip = request.client.host if request.client else "?"
    security.throttle_check("setup:" + ip)
    if not secrets.compare_digest(body.token, SETUP_TOKEN):
        security.throttle_fail("setup:" + ip)
        raise HTTPException(403, "Invalid setup token (see the server console)")
    security.check_password_policy(body.password)
    uid = db.insert("users", username=body.username, pw_hash=security.hash_password(body.password), role="admin", created=now())
    db.audit(body.username, "setup", "users", "admin created", ip)
    u = db.one("SELECT * FROM users WHERE id=?", (uid,))
    return {"token": security.make_token(u), "user": {"username": u["username"], "role": u["role"]}}


def _session(u: dict, ip: str) -> dict:
    db.update("users", u["id"], last_login=now())
    db.audit(u["username"], "login", "", "", ip)
    hooks.emit("user.login", {"user": u["username"]})
    need = security.mfa_required_for(u) and not u["mfa_enabled"]
    return {"token": security.make_token(u, **({"enroll_only": True} if need else {})),
            "user": {"username": u["username"], "role": u["role"]}, "mfa_enroll_required": need}


@app.post("/api/auth/login")
def login(body: LoginIn, request: Request):
    ip = request.client.host if request.client else "?"
    keys = [f"u:{body.username.lower()}", f"ip:{ip}"]
    for k in keys:
        security.throttle_check(k)
    u = db.one("SELECT * FROM users WHERE username=?", (body.username,))
    ok = security.verify_password(body.password, u["pw_hash"]) if u else security.verify_password(body.password, "x$1$1$1$AA==$AA==")
    if not u or not ok or u["disabled"]:
        for k in keys:
            security.throttle_fail(k)
        db.audit(body.username, "login_failed", "", "", ip)
        raise HTTPException(401, "Invalid username or password")
    for k in keys:
        security.throttle_clear(k)
    if u["mfa_enabled"]:  # password accepted; a second factor is still required before any session exists
        return {"mfa_required": True, "mfa_token": security.mfa_challenge_token(u)}
    return _session(u, ip)


@app.post("/api/auth/login/mfa")
def login_mfa(body: MfaLoginIn, request: Request):
    ip = request.client.host if request.client else "?"
    name = security.read_mfa_challenge(body.mfa_token)
    keys = [f"mfa:{name.lower()}", f"ip:{ip}"]
    for k in keys:
        security.throttle_check(k)
    u = db.one("SELECT * FROM users WHERE username=?", (name,))
    if not u or u["disabled"] or not u["mfa_enabled"]:
        raise HTTPException(401, "Verification failed")
    if not routes_account._check_second_factor(u, body.code):
        for k in keys:
            security.throttle_fail(k)
        db.audit(name, "mfa_failed", "", "", ip)
        raise HTTPException(401, "That code is not valid or was already used")
    for k in keys:
        security.throttle_clear(k)
    return _session(u, ip)


@app.get("/api/auth/me")
def me(user: dict = Depends(current_user)):
    return {"username": user["username"], "role": user["role"], "level": roles.effective_level(user["role"]), "privs": sorted(roles.privs_of(user["role"])),
            "version": __version__, "mfa_enabled": bool(user["mfa_enabled"]),
            "email": user["email"], "mfa_enroll_required": security.mfa_required_for(user) and not user["mfa_enabled"]}


class PwChange(BaseModel):
    current: str
    new: str


@app.post("/api/auth/password")
def change_password(body: PwChange, user: dict = Depends(current_user)):
    if not security.verify_password(body.current, user["pw_hash"]):
        raise HTTPException(403, "Current password incorrect")
    security.check_password_policy(body.new)
    db.update("users", user["id"], pw_hash=security.hash_password(body.new))
    log(user, "password_change", user["username"])
    return {"ok": True}


# =========================================================================== users
class UserIn(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.\-]+$")
    password: Optional[str] = None
    role: str = Field("viewer", pattern=r"^[a-z][a-z0-9_-]{1,31}$")
    email: Optional[str] = None

    @field_validator("email")
    @classmethod
    def _email(cls, v):
        if v in (None, ""):
            return None
        if not valid_email(v.strip()):
            raise ValueError("Enter a valid email address, for example name@company.com")
        return v.strip()
    disabled: bool = False


@app.get("/api/users")
def users(user: dict = Depends(require("admin"))):
    return db.q("SELECT id,username,role,email,disabled,created,last_login,mfa_enabled FROM users ORDER BY username")


def _check_assignable(actor: dict, role: str) -> None:
    """A role can only be given if it exists and carries no privilege the person giving it lacks (no promoting yourself or others past your own access)."""
    if not roles.is_valid_role(role):
        raise HTTPException(400, "Unknown role")
    if not roles.privs_of(role) <= roles.privs_of(actor["role"]):
        raise HTTPException(403, "You cannot give a role that has more privileges than yours")


@app.post("/api/users")
def create_user(body: UserIn, user: dict = Depends(require("admin"))):
    if not body.password:
        raise HTTPException(400, "Password required")
    security.check_password_policy(body.password)
    if db.one("SELECT 1 FROM users WHERE username=?", (body.username,)):
        raise HTTPException(409, "Username exists")
    _check_assignable(user, body.role)
    _check_assignable(user, body.role)
    uid = db.insert("users", username=body.username, pw_hash=security.hash_password(body.password), role=body.role,
                    email=body.email, created=now())
    log(user, "user_create", body.username, body.role)
    return {"id": uid}


@app.put("/api/users/{uid}")
def edit_user(uid: int, body: UserIn, user: dict = Depends(require("admin"))):
    target = db.one("SELECT * FROM users WHERE id=?", (uid,))
    if not target:
        raise HTTPException(404, "Not found")
    if target["username"] == user["username"] and (roles.effective_level(body.role) < roles.effective_level(user["role"]) or body.disabled):
        raise HTTPException(400, "You cannot demote or disable yourself")
    _check_assignable(user, body.role)
    vals = dict(role=body.role, email=body.email, disabled=int(body.disabled))
    if body.password:
        security.check_password_policy(body.password)
        vals["pw_hash"] = security.hash_password(body.password)
    db.update("users", uid, **vals)
    log(user, "user_edit", target["username"], body.role)
    return {"ok": True}


@app.delete("/api/users/{uid}")
def delete_user(uid: int, user: dict = Depends(require("admin"))):
    t = db.one("SELECT * FROM users WHERE id=?", (uid,))
    if not t or t["username"] == user["username"]:
        raise HTTPException(400, "Cannot delete this user")
    db.run("DELETE FROM users WHERE id=?", (uid,))
    log(user, "user_delete", t["username"])
    return {"ok": True}


# =========================================================================== credentials
class CredIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    kind: Literal["ssh_password", "ssh_key", "winrm"]
    username: str
    password: Optional[str] = None
    private_key: Optional[str] = None
    passphrase: Optional[str] = None
    sudo_password: Optional[str] = None
    transport: Literal["ntlm", "kerberos", "basic", "credssp"] = "ntlm"


@app.get("/api/credentials")
def creds(user: dict = Depends(require("technician"))):
    rows = db.q("SELECT id,name,kind,username,created FROM credentials ORDER BY name")
    for r in rows:
        r["devices"] = db.one("SELECT COUNT(*) n FROM devices WHERE credential_id=?", (r["id"],))["n"]
    return rows


@app.post("/api/credentials")
def add_cred(body: CredIn, user: dict = Depends(require("admin"))):
    secret = {k: v for k, v in body.model_dump().items() if k in ("password", "private_key", "passphrase", "sudo_password", "transport") and v}
    if body.kind == "ssh_key" and not body.private_key:
        raise HTTPException(400, "Private key required")
    if body.kind != "ssh_key" and not body.password:
        raise HTTPException(400, "Password required")
    try:
        cid = db.insert("credentials", name=body.name, kind=body.kind, username=body.username, secret=security.seal(secret), created=now())
    except Exception:
        raise HTTPException(409, "A credential with that name exists")
    log(user, "credential_create", body.name, body.kind)
    return {"id": cid}


@app.delete("/api/credentials/{cid}")
def del_cred(cid: int, user: dict = Depends(require("admin"))):
    if db.one("SELECT 1 FROM devices WHERE credential_id=?", (cid,)):
        raise HTTPException(409, "Credential is in use by devices")
    db.run("DELETE FROM credentials WHERE id=?", (cid,))
    log(user, "credential_delete", str(cid))
    return {"ok": True}


# =========================================================================== devices
class DeviceIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    address: str = Field("", max_length=253)
    os_family: Literal["windows", "linux", "macos", "android", "ios"]
    protocol: Optional[Literal["ssh", "winrm", "winrm-https", "mobile"]] = None
    port: Optional[int] = Field(None, ge=1, le=65535)
    credential_id: Optional[int] = None
    tags: str = ""
    role: str = "workstation"
    allow_insecure_tls: bool = False
    use_sudo: bool = True
    notes: str = ""


def _norm_device(b: DeviceIn, self_id: int | None = None) -> dict:
    mob = b.os_family in mobile.MOBILE_FAMILIES
    address = b.address.strip()
    if mob:
        address = address or f"mobile-{secrets.token_hex(4)}"
        proto = "mobile"
    else:
        if not address or not HOST_RE.match(address):
            raise HTTPException(400, f"Invalid address: {b.address or '(empty)'}")
        proto = b.protocol or ("winrm-https" if b.os_family == "windows" else "ssh")
        if (b.os_family == "windows") != proto.startswith("winrm"):
            raise HTTPException(400, "Windows requires winrm/winrm-https; Linux/macOS require ssh")
    dup = db.one("SELECT id FROM devices WHERE address=? AND COALESCE(port,0)=COALESCE(?,0)", (address, b.port))
    if dup and dup["id"] != self_id:
        raise HTTPException(409, "A device with this address and port already exists")
    if b.credential_id and not db.one("SELECT 1 FROM credentials WHERE id=?", (b.credential_id,)):
        raise HTTPException(400, "Credential not found")
    return dict(name=b.name.strip(), address=address, os_family=b.os_family, protocol=proto, port=b.port, credential_id=None if mob else b.credential_id,
                tags=",".join(t.strip() for t in b.tags.split(",") if t.strip()), role=b.role,
                allow_insecure_tls=int(b.allow_insecure_tls), use_sudo=int(b.use_sudo), notes=b.notes)


DEVICE_LIST_SQL = """SELECT d.*, (SELECT a.mac FROM net_assets a WHERE a.address=d.address) asset_mac,
 (SELECT COUNT(*) FROM findings f WHERE f.device_id=d.id AND f.status='open' AND f.severity='critical') crit,
 (SELECT COUNT(*) FROM findings f WHERE f.device_id=d.id AND f.status='open' AND f.severity='high') high,
 (SELECT COUNT(*) FROM findings f WHERE f.device_id=d.id AND f.status='open') open_findings,
 (SELECT COUNT(*) FROM compliance c WHERE c.device_id=d.id AND c.result='pass') cpass,
 (SELECT COUNT(*) FROM compliance c WHERE c.device_id=d.id AND c.result='fail') cfail
 FROM devices d ORDER BY d.name COLLATE NOCASE"""


@app.get("/api/devices")
def devices(user: dict = Depends(current_user)):
    return [pub_device(d) for d in db.q(DEVICE_LIST_SQL)]


@app.post("/api/devices")
def add_device(body: DeviceIn, user: dict = Depends(require("technician"))):
    vals = _norm_device(body)
    out = {}
    if vals["os_family"] in mobile.MOBILE_FAMILIES:
        tok, h = mobile.new_token()
        vals["mobile_token"] = h
        out["mobile_token"] = tok  # shown once
    did = db.insert("devices", created=now(), managed_by="manual", **vals)
    db.sync_assets()
    log(user, "device_create", body.name, vals["address"])
    hooks.emit("device.created", {"device_id": did, "name": vals["name"], "address": vals["address"], "via": "manual"})
    return {"id": did, **out}


@app.post("/api/devices/bulk")
def bulk_devices(rows: list[DeviceIn], user: dict = Depends(require("technician"))):
    if len(rows) > 2000:
        raise HTTPException(400, "Too many rows")
    prepared = []
    for i, r in enumerate(rows, 1):  # validate everything first so a bad row cannot leave a half-imported file
        try:
            v = _norm_device(r)
        except HTTPException as e:
            raise HTTPException(e.status_code, f"Row {i} ({r.name}): {e.detail}")
        if any(p["address"] == v["address"] for p in prepared):
            raise HTTPException(409, f"Row {i} ({r.name}): address {v['address']} appears twice in the file")
        prepared.append(v)
    for v in prepared:
        db.insert("devices", created=now(), managed_by="import", **v)
    db.sync_assets()
    log(user, "device_bulk_import", str(len(prepared)))
    hooks.emit("device.created", {"count": len(prepared), "via": "import"})
    return {"imported": len(prepared)}


@app.get("/api/devices/{dev_id}")
def device_detail(dev_id: int, user: dict = Depends(current_user)):
    d = dev_or_404(dev_id)
    out = pub_device(d, full=True)
    out["software_count"] = db.one("SELECT COUNT(*) n FROM software WHERE device_id=?", (dev_id,))["n"]
    comp = db.q("SELECT check_id,title,severity,result,detail,checked FROM compliance WHERE device_id=? ORDER BY result DESC, severity", (dev_id,))
    out["compliance"], out["compliance_score"] = comp, compliance.score(comp)
    out["actions"] = actions.catalog(d["os_family"])
    return out


@app.put("/api/devices/{dev_id}")
def edit_device(dev_id: int, body: DeviceIn, user: dict = Depends(require("technician"))):
    d = dev_or_404(dev_id)
    vals = _norm_device(body, dev_id)
    if vals["address"] != d["address"]:
        vals["host_key"] = None  # re-pin on next connect
        vals["tls_pin"] = None
    if vals["os_family"] != d["os_family"] and (vals["os_family"] in mobile.MOBILE_FAMILIES) != (d["os_family"] in mobile.MOBILE_FAMILIES):
        raise HTTPException(400, "A device cannot switch between desktop/server and mobile. Add it as a new device instead.")
    if d["os_family"] in mobile.MOBILE_FAMILIES:
        vals["address"] = d["address"]
    db.update("devices", dev_id, **vals)
    db.sync_assets()
    log(user, "device_edit", d["name"])
    hooks.emit("device.updated", {"device_id": dev_id, "name": vals["name"]})
    return {"ok": True}


@app.post("/api/devices/{dev_id}/clear-hostkey")
def clear_hostkey(dev_id: int, user: dict = Depends(require("admin"))):
    d = dev_or_404(dev_id)
    db.update("devices", dev_id, host_key=None, tls_pin=None)  # SSH host key and WinRM certificate are both re-trusted on the next connect
    log(user, "hostkey_clear", d["name"])
    return {"ok": True}


@app.delete("/api/devices/{dev_id}")
def del_device(dev_id: int, user: dict = Depends(require("admin"))):
    d = dev_or_404(dev_id)
    db.run("DELETE FROM devices WHERE id=?", (dev_id,))  # software, findings and compliance rows cascade
    db.run("UPDATE tickets SET device_id=NULL WHERE device_id=?", (dev_id,))
    db.run("UPDATE tasks SET device_id=NULL WHERE device_id=?", (dev_id,))
    db.run("UPDATE deployment_runs SET device_id=NULL WHERE device_id=?", (dev_id,))
    db.sync_assets()  # the discovered host becomes "unmanaged" again
    log(user, "device_delete", d["name"])
    hooks.emit("device.deleted", {"device_id": dev_id, "name": d["name"], "address": d["address"]})
    ops.snapshot_metrics(force=True)
    return {"ok": True}


@app.post("/api/devices/{dev_id}/test")
def device_test(dev_id: int, user: dict = Depends(require("technician"))):
    d = dev_or_404(dev_id)
    if d["os_family"] in mobile.MOBILE_FAMILIES:
        raise HTTPException(400, "Phones and tablets are not contacted directly. They report through the check-in API.")
    try:
        res = connectors.test(d)
    except Exception as e:  # noqa: BLE001
        diag = diagnose(e, f"connection test for {d['name']}")
        db.update("devices", dev_id, status="offline", last_error=json.dumps(diag), last_error_at=now())
        raise HTTPException(502, f"{diag['message']} {diag['hint']} (ref {diag['ref']})")
    db.update("devices", dev_id, status="online", last_seen=now(), last_error=None, last_error_at=None)
    return res


@app.get("/api/devices/{dev_id}/tasks")
def device_tasks(dev_id: int, user: dict = Depends(current_user)):
    """Scan and action history for one device, including failures and where to look next."""
    dev_or_404(dev_id)
    return db.q("SELECT id,kind,status,created,finished,created_by,log FROM tasks WHERE device_id=? ORDER BY id DESC LIMIT 30", (dev_id,))


@app.get("/api/devices/{dev_id}/software")
def device_software(dev_id: int, user: dict = Depends(current_user)):
    dev_or_404(dev_id)
    rows = db.q("SELECT name,version,publisher FROM software WHERE device_id=? ORDER BY name COLLATE NOCASE", (dev_id,))
    fixes = {}  # an open finding with a fixed version means an update is needed
    for f in db.q("SELECT package, fixed FROM findings WHERE device_id=? AND status='open' AND COALESCE(fixed,'')<>'' AND COALESCE(package,'')<>''", (dev_id,)):
        fixes.setdefault(f["package"], f["fixed"])
    for r in rows:
        if r["name"] in fixes:
            r["fix"] = fixes[r["name"]]
    return rows


class SoftwareActionIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    action: Literal["uninstall", "update"]


@app.post("/api/devices/{dev_id}/software/action")
def software_action(dev_id: int, body: SoftwareActionIn, user: dict = Depends(require("admin"))):
    """Uninstall or update one program from the device's software list. Only programs ITCenteral inventoried can be targeted."""
    d = dev_or_404(dev_id)
    if d["os_family"] in mobile.MOBILE_FAMILIES:
        raise HTTPException(400, "Apps on phones and tablets are managed by their owner or your MDM")
    if not db.one("SELECT 1 FROM software WHERE device_id=? AND name=?", (dev_id, body.name)):
        raise HTTPException(404, "That program is not in this device's software list. Scan the device first.")
    try:
        cmd = actions.software_command(d, body.name, body.action)
    except UserError as e:
        raise HTTPException(400, str(e))
    log(user, "software_" + body.action, d["name"], body.name)
    c = connectors.connect(d)
    try:
        r = c.run(cmd, timeout=900, sudo=True)
    finally:
        c.close()
    text = (r.out + (("\n" + r.err) if r.err else ""))[-8000:]
    hint = actions.privilege_hint(d, text) if r.rc else ""
    if r.rc == 0 and body.action == "uninstall":
        db.run("DELETE FROM software WHERE device_id=? AND name=?", (dev_id, body.name))
    return {"rc": r.rc, "ok": r.rc in (0, 3010), "output": text + (f"\n\nPrivilege hint: {hint}" if hint else "")}


@app.get("/api/devices/{dev_id}/findings")
def device_findings(dev_id: int, user: dict = Depends(current_user)):
    dev_or_404(dev_id)
    return db.q("""SELECT * FROM findings WHERE device_id=? ORDER BY status='open' DESC, kev DESC,
                   CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END DESC""", (dev_id,))


class ScanIn(BaseModel):
    mode: Literal["inventory", "vulns", "full"] = "full"


@app.post("/api/devices/{dev_id}/scan")
def scan(dev_id: int, body: ScanIn, user: dict = Depends(require("technician"))):
    d = dev_or_404(dev_id)
    fn = {"inventory": ops.inventory, "vulns": ops.vuln_scan, "full": ops.full_scan}[body.mode]
    log(user, "scan", d["name"], body.mode)
    return {"task_id": ops.submit(f"scan:{body.mode}", d["name"], lambda lg: fn(dev_id, lg), user["username"], device_id=dev_id)}


class FleetScanIn(BaseModel):
    device_ids: list[int]
    mode: Literal["inventory", "vulns", "full"] = "full"


@app.post("/api/scan/fleet")
def scan_fleet(body: FleetScanIn, user: dict = Depends(require("technician"))):
    fn = {"inventory": ops.inventory, "vulns": ops.vuln_scan, "full": ops.full_scan}[body.mode]
    log(user, "scan_fleet", str(len(body.device_ids)), body.mode)
    return {"task_id": ops.submit(f"fleet:{body.mode}", f"{len(body.device_ids)} devices",
                                  lambda lg: ops.fleet(fn, body.device_ids, lg), user["username"])}


class ActionIn(BaseModel):
    params: dict = {}


@app.post("/api/devices/{dev_id}/actions/{action}")
def run_action(dev_id: int, action: str, body: ActionIn, request: Request, user: dict = Depends(current_user)):
    d = dev_or_404(dev_id)
    spec = actions.ACTIONS.get(action)
    if not spec or d["os_family"] not in spec:
        raise HTTPException(404, "Unknown action")
    if not security.rank_ok(user, spec["role"], request):
        raise HTTPException(403, f"Requires {spec['role']} role" if user["role"] in security.ROLES else "Your role does not include this privilege")
    log(user, f"action:{action}", d["name"], json.dumps(body.params)[:300])
    r = actions.execute(d, action, {k: str(v) for k, v in body.params.items()})
    text = (r.out + (("\n" + r.err) if r.err else ""))[-20000:]
    hint = (actions.privilege_hint(d, text) or actions.error_hint(text)) if r.rc else ""
    return {"rc": r.rc, "output": text + (f"\n\nHint: {hint}" if hint else "")}


class ScriptIn(BaseModel):
    script: str = Field(min_length=1, max_length=20000)


@app.post("/api/devices/{dev_id}/script")
def run_script(dev_id: int, body: ScriptIn, user: dict = Depends(require("admin"))):
    d = dev_or_404(dev_id)
    log(user, "run_script", d["name"], body.script[:1500])
    r = actions.run_script(d, body.script)
    text = (r.out + (("\n" + r.err) if r.err else ""))[-20000:]
    hint = (actions.privilege_hint(d, text) or actions.error_hint(text)) if r.rc else ""
    return {"rc": r.rc, "output": text + (f"\n\nHint: {hint}" if hint else "")}


class RemediateIn(BaseModel):
    check_id: str


@app.post("/api/devices/{dev_id}/remediate")
def remediate(dev_id: int, body: RemediateIn, user: dict = Depends(require("admin"))):
    d = dev_or_404(dev_id)
    log(user, "remediate", d["name"], body.check_id)
    r = actions.remediate(d, body.check_id)
    text = (r.out + (("\n" + r.err) if r.err else ""))[-4000:]
    hint = actions.privilege_hint(d, text) or actions.error_hint(text) if r.rc else ""
    if r.rc and not text.strip():
        text = f"The command exited with code {r.rc} and printed nothing."
    return {"rc": r.rc, "output": text + (f"\n\nHint: {hint}" if hint else "")}


# =========================================================================== dashboard / vulns / compliance
@app.get("/api/dashboard")
def dashboard(user: dict = Depends(current_user)):
    devs = db.q("SELECT os_family, status FROM devices")
    sev = {r["severity"]: r["n"] for r in db.q("SELECT severity, COUNT(*) n FROM findings WHERE status='open' GROUP BY severity")}
    cp = db.one("SELECT SUM(result='pass') p, SUM(result='fail') f FROM compliance") or {}
    total = (cp.get("p") or 0) + (cp.get("f") or 0)
    top = db.q("""SELECT d.id, d.name, COUNT(*) n, SUM(f.kev) kev FROM findings f JOIN devices d ON d.id=f.device_id
                  WHERE f.status='open' AND f.severity IN ('critical','high') GROUP BY d.id ORDER BY kev DESC, n DESC LIMIT 6""")
    return {
        "devices": {"total": len(devs), "online": sum(d["status"] == "online" for d in devs), "offline": sum(d["status"] == "offline" for d in devs),
                    "by_os": {f: sum(d["os_family"] == f for d in devs) for f in ("windows", "linux", "macos", "android", "ios")}},
        "findings": {"critical": sev.get("critical", 0), "high": sev.get("high", 0), "medium": sev.get("medium", 0), "low": sev.get("low", 0),
                     "kev": db.one("SELECT COUNT(*) n FROM findings WHERE status='open' AND kev=1")["n"]},
        "compliance_pct": round(100 * (cp.get("p") or 0) / total) if total else None,
        "tickets": {s: db.one("SELECT COUNT(*) n FROM tickets WHERE status=?", (s,))["n"] for s in ("open", "in_progress", "waiting")},
        "monitors": {"up": db.one("SELECT COUNT(*) n FROM monitors WHERE status='up'")["n"], "down": db.one("SELECT COUNT(*) n FROM monitors WHERE status='down'")["n"]},
        "kinds": {r["kind"]: r["n"] for r in db.q("SELECT kind, COUNT(*) n FROM findings WHERE status='open' GROUP BY kind")},
        "trend": db.q("SELECT ts,devices,online,critical,high,medium,low,compliance FROM metrics WHERE ts > ? ORDER BY ts", (time.time() - 30 * 86400,))[-240:],
        "never_scanned": db.one("SELECT COUNT(*) n FROM devices WHERE last_scan IS NULL AND os_family NOT IN ('android','ios')")["n"],
        "top_risk": top, "recent_tasks": db.q("SELECT id,kind,target,status,created FROM tasks ORDER BY id DESC LIMIT 8"),
        "update": db.get_setting("update_status"), "version": __version__,
    }


@app.get("/api/vulns")
def list_vulns(severity: str = "", status: str = "open", kev: bool = False, kind: str = "", q: str = "", limit: int = 500,
               user: dict = Depends(current_user)):
    sql, args = ["SELECT f.*, d.name device_name FROM findings f JOIN devices d ON d.id=f.device_id WHERE 1=1"], []
    if status:
        sql.append("AND f.status=?"); args.append(status)
    if severity:
        sql.append("AND f.severity=?"); args.append(severity)
    if kind:
        sql.append("AND f.kind=?"); args.append(kind)
    if kev:
        sql.append("AND f.kev=1")
    if q:
        sql.append("AND (f.ref LIKE ? OR f.title LIKE ? OR f.package LIKE ? OR d.name LIKE ?)"); args += [f"%{q}%"] * 4
    sql.append("ORDER BY f.kev DESC, CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END DESC, f.last_seen DESC LIMIT ?")
    args.append(min(limit, 5000))
    return db.q(" ".join(sql), args)


class AckIn(BaseModel):
    status: Literal["open", "acknowledged", "accepted_risk"]


@app.put("/api/vulns/{fid}")
def set_vuln_status(fid: int, body: AckIn, user: dict = Depends(require("technician"))):
    db.update("findings", fid, status=body.status)
    log(user, "finding_status", str(fid), body.status)
    return {"ok": True}


@app.get("/api/compliance")
def compliance_overview(user: dict = Depends(current_user)):
    rows = db.q("""SELECT c.check_id, c.title, c.severity, SUM(c.result='pass') pass, SUM(c.result='fail') fail, SUM(c.result='unknown') unknown
                   FROM compliance c GROUP BY c.check_id ORDER BY fail DESC""")
    return {"checks": rows, "catalog": compliance.catalog()}


# =========================================================================== MDM policies
class PolicyIn(BaseModel):
    name: str
    description: str = ""
    os_family: Literal["", "windows", "linux", "macos", "android", "ios"] = ""
    tag_filter: str = ""
    checks: list[str]
    auto_remediate: bool = False


@app.get("/api/mdm/policies")
def policies(user: dict = Depends(current_user)):
    rows = db.q("SELECT * FROM mdm_policies ORDER BY name")
    for r in rows:
        r["checks"] = json.loads(r["checks"])
    return rows


@app.post("/api/mdm/policies")
def add_policy(body: PolicyIn, user: dict = Depends(require("admin"))):
    bad = [c for c in body.checks if c not in compliance.CHECKS]
    if bad:
        raise HTTPException(400, f"Unknown checks: {bad}")
    try:
        pid = db.insert("mdm_policies", name=body.name, description=body.description, os_family=body.os_family, tag_filter=body.tag_filter,
                        checks=json.dumps(body.checks), auto_remediate=int(body.auto_remediate), created=now())
    except Exception:
        raise HTTPException(409, "Policy name exists")
    log(user, "policy_create", body.name)
    return {"id": pid}


@app.delete("/api/mdm/policies/{pid}")
def del_policy(pid: int, user: dict = Depends(require("admin"))):
    db.run("DELETE FROM mdm_policies WHERE id=?", (pid,))
    log(user, "policy_delete", str(pid))
    return {"ok": True}


@app.post("/api/mdm/policies/{pid}/apply")
def apply_policy(pid: int, user: dict = Depends(require("admin"))):
    log(user, "policy_apply", str(pid))
    return {"task_id": ops.submit("mdm_policy", f"policy {pid}", lambda lg: ops.apply_policy(pid, lg), user["username"])}


# =========================================================================== helpdesk
class TicketIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    body: str = ""
    priority: Literal["low", "normal", "high", "urgent"] = "normal"
    category: str = "general"
    requester: str = ""
    assignee: str = ""
    device_id: Optional[int] = None
    status: Literal["open", "in_progress", "waiting", "resolved", "closed"] = "open"


@app.get("/api/tickets")
def tickets(status: str = "", user: dict = Depends(current_user)):
    sql = "SELECT t.*, d.name device_name FROM tickets t LEFT JOIN devices d ON d.id=t.device_id"
    args = []
    if status == "active":
        sql += " WHERE t.status IN ('open','in_progress','waiting')"
    elif status:
        sql += " WHERE t.status=?"; args.append(status)
    return db.q(sql + " ORDER BY CASE t.priority WHEN 'urgent' THEN 4 WHEN 'high' THEN 3 WHEN 'normal' THEN 2 ELSE 1 END DESC, t.updated DESC LIMIT 1000", args)


@app.post("/api/tickets")
def add_ticket(body: TicketIn, user: dict = Depends(require("technician"))):
    tid = db.insert("tickets", created=now(), updated=now(), **body.model_dump())
    log(user, "ticket_create", str(tid), body.title)
    return {"id": tid}


@app.get("/api/tickets/{tid}")
def ticket(tid: int, user: dict = Depends(current_user)):
    t = db.one("SELECT t.*, d.name device_name FROM tickets t LEFT JOIN devices d ON d.id=t.device_id WHERE t.id=?", (tid,))
    if not t:
        raise HTTPException(404, "Not found")
    t["comments"] = db.q("SELECT * FROM ticket_comments WHERE ticket_id=? ORDER BY id", (tid,))
    return t


@app.put("/api/tickets/{tid}")
def edit_ticket(tid: int, body: TicketIn, user: dict = Depends(require("technician"))):
    vals = body.model_dump()
    vals["updated"] = now()
    vals["closed"] = now() if body.status in ("resolved", "closed") else None
    db.update("tickets", tid, **vals)
    log(user, "ticket_edit", str(tid), body.status)
    return {"ok": True}


class CommentIn(BaseModel):
    body: str = Field(min_length=1, max_length=10000)


@app.post("/api/tickets/{tid}/comments")
def comment(tid: int, body: CommentIn, user: dict = Depends(require("technician"))):
    db.insert("ticket_comments", ticket_id=tid, author=user["username"], body=body.body, created=now())
    db.run("UPDATE tickets SET updated=? WHERE id=?", (now(), tid))
    return {"ok": True}


@app.delete("/api/tickets/{tid}")
def del_ticket(tid: int, user: dict = Depends(require("admin"))):
    db.run("DELETE FROM tickets WHERE id=?", (tid,))
    log(user, "ticket_delete", str(tid))
    return {"ok": True}


class KBIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    body: str = ""
    tags: str = ""


@app.get("/api/kb")
def kb_list(q: str = "", user: dict = Depends(current_user)):
    if q:
        return db.q("SELECT * FROM kb WHERE title LIKE ? OR body LIKE ? OR tags LIKE ? ORDER BY updated DESC", [f"%{q}%"] * 3)
    return db.q("SELECT * FROM kb ORDER BY updated DESC LIMIT 500")


@app.post("/api/kb")
def kb_add(body: KBIn, user: dict = Depends(require("technician"))):
    return {"id": db.insert("kb", author=user["username"], created=now(), updated=now(), **body.model_dump())}


@app.post("/api/kb/starter")
def kb_starter(user: dict = Depends(require("technician"))):
    """Add the built-in how-to articles (articles with the same title are left alone)."""
    n = kb_seed.install(user["username"])
    log(user, "kb_starter", "", f"{n} added")
    return {"added": n}


@app.put("/api/kb/{kid}")
def kb_edit(kid: int, body: KBIn, user: dict = Depends(require("technician"))):
    db.update("kb", kid, updated=now(), **body.model_dump())
    return {"ok": True}


@app.delete("/api/kb/{kid}")
def kb_del(kid: int, user: dict = Depends(require("technician"))):
    db.run("DELETE FROM kb WHERE id=?", (kid,))
    return {"ok": True}


# --- optional public self-service portal (disabled by default)
class PortalIn(BaseModel):
    name: str = Field(min_length=1, max_length=80, pattern=r"^[^<>\r\n]+$")
    email: str = Field(min_length=3, max_length=120)
    title: str = Field(min_length=3, max_length=200)
    body: str = Field(max_length=5000)

    @field_validator("email")
    @classmethod
    def _email(cls, v: str) -> str:
        if not valid_email(v.strip()):
            raise ValueError("Enter a valid email address, for example name@company.com")
        return v.strip()


@app.post("/api/portal/tickets")
def portal_ticket(body: PortalIn, request: Request):
    if not db.get_setting("portal_enabled", False):
        raise HTTPException(404, "Not found")
    ip = request.client.host if request.client else "?"
    security.throttle_check("portal:" + ip)
    security.throttle_fail("portal:" + ip)  # at most 5 submissions per 15 minutes per IP
    tid = db.insert("tickets", title=body.title, body=body.body, requester=f"{body.name} <{body.email}>", category="portal",
                    created=now(), updated=now())
    return {"ticket": tid}


@app.get("/api/portal/status")
def portal_status():
    return {"enabled": bool(db.get_setting("portal_enabled", False))}


# =========================================================================== deployment
class PackageIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    description: str = ""
    version: str = ""
    defs: dict


@app.get("/api/packages")
def packages(user: dict = Depends(current_user)):
    rows = db.q("SELECT * FROM packages ORDER BY name COLLATE NOCASE")
    for r in rows:
        r["defs"] = json.loads(r["defs"])
    return rows


@app.post("/api/packages/upload")
async def upload_package_file(request: Request, filename: str, user: dict = Depends(require("admin"))):
    """Raw-body upload (the browser sends the File itself), streamed to disk and hashed. Admin only."""
    try:
        if int(request.headers.get("content-length", "0")) > deploy.MAX_UPLOAD:
            raise HTTPException(413, f"File is larger than the {deploy.MAX_UPLOAD // (1024 * 1024)} MB limit")
    except ValueError:
        raise HTTPException(400, "Bad Content-Length")
    up = deploy.Uploader(filename)  # validates the name/extension before anything is written
    try:
        async for chunk in request.stream():
            up.write(chunk)
        info = up.finish(user["username"])
    except BaseException:
        up.abort()
        raise
    log(user, "package_upload", filename, f"{info['size']} bytes sha256={info['sha256'][:12]}")
    return info


@app.get("/dl/{token}", include_in_schema=False)
def download_link(token: str, request: Request):
    """One-time, device-bound download of an uploaded installer (used by Windows targets)."""
    ip = request.client.host if request.client else ""
    xml = deploy.redeem_plist(token, ip)
    if xml:
        from fastapi.responses import Response
        return Response(xml, media_type="text/xml", headers={"Cache-Control": "no-store"})
    r = deploy.redeem_link(token, ip)
    if not r:
        raise HTTPException(404, "Not found")
    return FileResponse(r[0], filename=r[1], media_type="application/octet-stream")


@app.post("/api/packages")
def add_package(body: PackageIn, user: dict = Depends(require("admin"))):
    deploy.validate_defs(body.defs)
    try:
        pid = db.insert("packages", name=body.name, description=body.description, version=body.version, defs=json.dumps(body.defs), created=now())
    except Exception:
        raise HTTPException(409, "Package name exists")
    deploy.gc_files()
    log(user, "package_create", body.name)
    return {"id": pid}


@app.put("/api/packages/{pid}")
def edit_package(pid: int, body: PackageIn, user: dict = Depends(require("admin"))):
    deploy.validate_defs(body.defs)
    db.update("packages", pid, name=body.name, description=body.description, version=body.version, defs=json.dumps(body.defs))
    deploy.gc_files()
    log(user, "package_edit", body.name)
    return {"ok": True}


@app.delete("/api/packages/{pid}")
def del_package(pid: int, user: dict = Depends(require("admin"))):
    db.run("DELETE FROM packages WHERE id=?", (pid,))
    deploy.gc_files()
    log(user, "package_delete", str(pid))
    return {"ok": True}


class DeployIn(BaseModel):
    package_id: int
    action: Literal["install", "update", "uninstall"] = "install"
    device_ids: list[int] = Field(min_length=1, max_length=2000)


@app.post("/api/deployments")
def start_deploy(body: DeployIn, user: dict = Depends(require("admin"))):
    pkg = db.one("SELECT * FROM packages WHERE id=?", (body.package_id,))
    if not pkg:
        raise HTTPException(404, "Package not found")
    devs = [d for d in (db.one("SELECT * FROM devices WHERE id=?", (i,)) for i in body.device_ids) if d]
    if not devs:
        raise HTTPException(400, "No valid devices")
    log(user, "deploy", pkg["name"], f"{body.action} on {len(devs)} device(s)")
    return {"id": deploy.start(pkg, body.action, devs, user["username"])}


@app.get("/api/deployments")
def deployments(user: dict = Depends(current_user)):
    rows = db.q("SELECT * FROM deployments ORDER BY id DESC LIMIT 100")
    for r in rows:
        c = db.q("SELECT status, COUNT(*) n FROM deployment_runs WHERE deployment_id=? GROUP BY status", (r["id"],))
        r["counts"] = {x["status"]: x["n"] for x in c}
    return rows


@app.get("/api/deployments/{did}")
def deployment(did: int, user: dict = Depends(current_user)):
    d = db.one("SELECT * FROM deployments WHERE id=?", (did,))
    if not d:
        raise HTTPException(404, "Not found")
    d["runs"] = db.q("SELECT * FROM deployment_runs WHERE deployment_id=? ORDER BY id", (did,))
    return d


# =========================================================================== network
class DiscoverIn(BaseModel):
    cidr: str


@app.post("/api/network/discover")
def discover(body: DiscoverIn, user: dict = Depends(require("technician"))):
    network.parse_scope(body.cidr)  # validate synchronously for a clear error
    log(user, "net_discover", body.cidr)

    def job(lg):
        found = network.discover(body.cidr, progress=lg)
        ops.store_assets(found)
        lg(f"Discovery complete: {len(found)} host(s) responded")
    return {"task_id": ops.submit("net_discover", body.cidr, job, user["username"])}


@app.get("/api/network/assets")
def assets(user: dict = Depends(current_user)):
    rows = db.q("""SELECT a.*, d.name device_name FROM net_assets a LEFT JOIN devices d ON d.id=a.device_id
                   ORDER BY a.address""")
    for r in rows:
        r["ports"], r["snmp"] = json.loads(r["ports"] or "[]"), json.loads(r["snmp"] or "{}")
        r["hostname"] = names.short_name(r["hostname"] or "")  # computer name only, never name.domain

    def key(r):
        try:
            return (0, tuple(int(x) for x in r["address"].split(".")))
        except ValueError:
            return (1, (0,), r["address"])
    rows.sort(key=key)
    return rows


@app.get("/api/network/topology")
def topology(user: dict = Depends(current_user)):
    """Nodes for the network map: discovered hosts grouped by /24, flagged managed/unmanaged."""
    nodes = []
    for a in db.q("SELECT a.*, d.name device_name, d.status device_status, d.os_family FROM net_assets a LEFT JOIN devices d ON d.id=a.device_id"):
        ports = json.loads(a["ports"] or "[]")
        nodes.append({"id": a["id"], "address": a["address"], "name": names.short_name(a["hostname"] or "") or a["device_name"] or a["address"],
                      "mac": a["mac"], "os": a["os_guess"] or "Unknown", "managed": bool(a["device_id"]), "device_id": a["device_id"],
                      "status": a["device_status"] or "unmanaged", "ports": ports, "subnet": ".".join(a["address"].split(".")[:3]) + ".0/24"})
    return {"nodes": nodes, "monitors": db.q("SELECT id,name,kind,target,status FROM monitors")}


@app.delete("/api/network/assets/{aid}")
def del_asset(aid: int, user: dict = Depends(require("technician"))):
    a = db.one("SELECT device_id FROM net_assets WHERE id=?", (aid,))
    if a and a["device_id"]:
        raise HTTPException(409, "This host is a managed device. Delete the device first, then it can be removed from discovery.")
    db.run("DELETE FROM net_assets WHERE id=?", (aid,))
    return {"ok": True}


class SnmpIn(BaseModel):
    community: str = Field("public", max_length=64)


@app.post("/api/network/assets/{aid}/snmp")
def asset_snmp(aid: int, body: SnmpIn, user: dict = Depends(require("technician"))):
    a = db.one("SELECT * FROM net_assets WHERE id=?", (aid,))
    if not a:
        raise HTTPException(404, "Not found")
    try:
        res = network.snmp_get(a["address"], body.community)
    except (socket.timeout, TimeoutError):
        raise HTTPException(502, "No SNMP response (check the address, community string, and that SNMP is enabled)")
    except ValueError:
        raise HTTPException(502, "The device returned an SNMP error or an unreadable response")
    except Exception:
        logger.exception("SNMP query failed for %s", a["address"])
        raise HTTPException(502, "SNMP query failed")
    db.update("net_assets", aid, snmp=json.dumps(res))
    return res


class AdoptIn(BaseModel):
    name: Optional[str] = None
    os_family: Literal["windows", "linux", "macos"]
    credential_id: int


@app.post("/api/network/assets/{aid}/adopt")
def adopt(aid: int, body: AdoptIn, user: dict = Depends(require("technician"))):
    a = db.one("SELECT * FROM net_assets WHERE id=?", (aid,))
    if not a:
        raise HTTPException(404, "Not found")
    if not db.one("SELECT 1 FROM credentials WHERE id=?", (body.credential_id,)):
        raise HTTPException(400, "Credential not found")
    did = live.adopt(a, body.os_family, body.credential_id, body.name, managed_by="manual")
    log(user, "asset_adopt", a["address"])
    return {"device_id": did}


class TlsIn(BaseModel):
    host: str
    port: int = Field(443, ge=1, le=65535)


@app.post("/api/network/tls")
def tls(body: TlsIn, user: dict = Depends(require("technician"))):
    try:
        return network.tls_check(body.host, body.port)
    except ValueError:
        raise
    except Exception as e:
        logger.warning("TLS check failed for %s:%s: %r", body.host, body.port, e)
        raise HTTPException(502, "TLS check failed: " + network.safe_error(e))


class MonitorIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    kind: Literal["ping", "tcp", "http", "tls"]
    target: str = Field(min_length=1, max_length=300)
    port: Optional[int] = Field(None, ge=1, le=65535)
    interval_s: int = Field(300, ge=30, le=86400)


@app.get("/api/network/monitors")
def monitors(user: dict = Depends(current_user)):
    return db.q("SELECT * FROM monitors ORDER BY name COLLATE NOCASE")


@app.post("/api/network/monitors")
def add_monitor(body: MonitorIn, user: dict = Depends(require("technician"))):
    if body.kind != "http" and not network.HOST_RE.match(body.target):
        raise HTTPException(400, "Invalid host")
    if body.kind == "http" and not re.match(r"^https?://", body.target):
        raise HTTPException(400, "URL must start with http:// or https://")
    return {"id": db.insert("monitors", **body.model_dump())}


@app.delete("/api/network/monitors/{mid}")
def del_monitor(mid: int, user: dict = Depends(require("technician"))):
    db.run("DELETE FROM monitors WHERE id=?", (mid,))
    return {"ok": True}


# =========================================================================== Active Directory
class ADConfigIn(BaseModel):
    server: str
    port: Optional[int] = None
    use_ssl: bool = True
    verify_tls: bool = True
    base_dn: str
    bind_user: str
    bind_password: Optional[str] = None


@app.get("/api/ad/config")
def ad_config(user: dict = Depends(require("admin"))):
    return ad.public_config()


@app.put("/api/ad/config")
def ad_save(body: ADConfigIn, user: dict = Depends(require("admin"))):
    ad.save_config(body.model_dump())
    log(user, "ad_config", body.server)
    return {"ok": True}


@app.get("/api/ad/autodetect")
def ad_autodetect(user: dict = Depends(require("admin"))):
    """Suggest directory settings from this computer and from domain-joined Windows devices."""
    return {"suggestions": ad.autodetect(), "configured": bool(ad.get_config())}


@app.post("/api/ad/test")
def ad_test(user: dict = Depends(require("admin"))):
    return ad.test()


@app.get("/api/ad/users")
def ad_users(q: str = "", user: dict = Depends(require("technician"))):
    return ad.search_users(q)


class ADActionIn(BaseModel):
    action: Literal["unlock", "enable", "disable", "reset_password"]
    password: Optional[str] = None
    must_change: bool = True


@app.post("/api/ad/users/{sam}/action")
def ad_user_action(sam: str, body: ADActionIn, user: dict = Depends(require("technician"))):
    log(user, f"ad:{body.action}", sam)  # never log the password
    return {"message": ad.user_action(sam, body.action, body.password, body.must_change)}


@app.get("/api/ad/groups")
def ad_groups(q: str = "", user: dict = Depends(require("technician"))):
    return ad.search_groups(q)


@app.get("/api/ad/groups/members")
def ad_group_members(dn: str, user: dict = Depends(require("technician"))):
    return ad.group_members(dn)


class GroupMemberIn(BaseModel):
    sam: str
    group_dn: str
    add: bool = True


@app.post("/api/ad/groups/membership")
def ad_membership(body: GroupMemberIn, user: dict = Depends(require("admin"))):
    log(user, "ad:group_add" if body.add else "ad:group_remove", body.sam, body.group_dn)
    return {"message": ad.group_membership(body.sam, body.group_dn, body.add)}


class ADUserIn(BaseModel):
    sam: str = Field(min_length=1, max_length=20)
    password: str = Field(min_length=12, max_length=128)
    first: str = Field("", max_length=64)
    last: str = Field("", max_length=64)
    name: str = Field("", max_length=128)
    mail: str = Field("", max_length=256)
    department: str = Field("", max_length=128)
    title: str = Field("", max_length=128)
    ou: Optional[str] = Field(None, max_length=500)
    enabled: bool = True
    must_change: bool = True


class ADUserPatch(BaseModel):
    name: Optional[str] = Field(None, max_length=128)
    first: Optional[str] = Field(None, max_length=64)
    last: Optional[str] = Field(None, max_length=64)
    mail: Optional[str] = Field(None, max_length=256)
    department: Optional[str] = Field(None, max_length=128)
    title: Optional[str] = Field(None, max_length=128)
    phone: Optional[str] = Field(None, max_length=64)
    description: Optional[str] = Field(None, max_length=256)


class ADGroupIn(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    description: str = Field("", max_length=256)
    scope: Literal["global", "universal", "domainlocal"] = "global"
    security: bool = True
    ou: Optional[str] = Field(None, max_length=500)


class ADGroupPatch(BaseModel):
    dn: str = Field(min_length=3, max_length=500)
    description: str = Field("", max_length=256)


@app.post("/api/ad/users")
def ad_user_create(body: ADUserIn, user: dict = Depends(require("admin"))):
    log(user, "ad:user_create", body.sam)  # never log the password
    return {"message": ad.create_user(body.sam, body.password, body.first, body.last, body.name, body.mail, body.ou,
                                      body.department, body.title, body.enabled, body.must_change)}


@app.patch("/api/ad/users/{sam}")
def ad_user_update(sam: str, body: ADUserPatch, user: dict = Depends(require("admin"))):
    log(user, "ad:user_update", sam, ",".join(sorted(body.model_dump(exclude_none=True))))
    return {"message": ad.update_user(sam, body.model_dump(exclude_none=True))}


@app.delete("/api/ad/users/{sam}")
def ad_user_delete(sam: str, user: dict = Depends(require("admin"))):
    log(user, "ad:user_delete", sam)
    return {"message": ad.delete_user(sam)}


@app.post("/api/ad/groups")
def ad_group_create(body: ADGroupIn, user: dict = Depends(require("admin"))):
    log(user, "ad:group_create", body.name)
    return {"message": ad.create_group(body.name, body.description, body.scope, body.security, body.ou)}


@app.patch("/api/ad/groups")
def ad_group_update(body: ADGroupPatch, user: dict = Depends(require("admin"))):
    log(user, "ad:group_update", body.dn)
    return {"message": ad.update_group(body.dn, body.description)}


@app.delete("/api/ad/groups")
def ad_group_delete(dn: str, user: dict = Depends(require("admin"))):
    log(user, "ad:group_delete", dn)
    return {"message": ad.delete_group(dn)}


@app.get("/api/ad/computers")
def ad_computers(q: str = "", user: dict = Depends(require("technician"))):
    return ad.search_computers(q)


@app.post("/api/ad/audit")
def ad_audit(user: dict = Depends(require("admin"))):
    def job(lg):
        db.set_setting("ad_last_audit", {"ts": now(), "data": ad.audit()})
        lg("AD audit complete")
    log(user, "ad:audit")
    return {"task_id": ops.submit("ad_audit", "domain", job, user["username"])}


@app.get("/api/ad/audit")
def ad_audit_result(user: dict = Depends(require("technician"))):
    return db.get_setting("ad_last_audit")


# =========================================================================== jobs / tasks / audit / reports
class JobIn(BaseModel):
    name: str
    kind: Literal["inventory", "vuln_scan", "full_scan", "mdm_policy", "net_discover", "ad_audit", "update_check"]
    params: dict = {}
    interval_min: int = Field(ge=5, le=525600)
    enabled: bool = True


@app.get("/api/jobs")
def jobs(user: dict = Depends(current_user)):
    return db.q("SELECT * FROM jobs ORDER BY name")


@app.post("/api/jobs")
def add_job(body: JobIn, user: dict = Depends(require("admin"))):
    if body.kind == "net_discover":
        network.parse_scope(str(body.params.get("cidr", "")))
    jid = db.insert("jobs", name=body.name, kind=body.kind, params=json.dumps(body.params), interval_min=body.interval_min, enabled=int(body.enabled))
    log(user, "job_create", body.name)
    return {"id": jid}


@app.put("/api/jobs/{jid}/toggle")
def toggle_job(jid: int, user: dict = Depends(require("admin"))):
    db.run("UPDATE jobs SET enabled = 1-enabled WHERE id=?", (jid,))
    return {"ok": True}


@app.delete("/api/jobs/{jid}")
def del_job(jid: int, user: dict = Depends(require("admin"))):
    db.run("DELETE FROM jobs WHERE id=?", (jid,))
    log(user, "job_delete", str(jid))
    return {"ok": True}


@app.get("/api/tasks")
def tasks(user: dict = Depends(current_user)):
    return db.q("SELECT id,kind,target,status,created,finished,created_by,device_id FROM tasks ORDER BY id DESC LIMIT 100")


@app.get("/api/tasks/{tid}")
def task(tid: int, user: dict = Depends(current_user)):
    t = db.one("SELECT * FROM tasks WHERE id=?", (tid,))
    if not t:
        raise HTTPException(404, "Not found")
    return t


@app.get("/api/audit")
def audit_log(page: int = 1, size: int = 50, q: str = "", actor: str = "", user: dict = Depends(require("admin"))):
    """One page of the audit trail, newest first, so a long history never loads all at once."""
    size = max(10, min(size, 200))
    where, args = [], []
    if q.strip():
        like = "%" + q.strip()[:100].replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        where.append("(actor LIKE ? ESCAPE '\\' OR action LIKE ? ESCAPE '\\' OR target LIKE ? ESCAPE '\\' OR detail LIKE ? ESCAPE '\\' OR ip LIKE ? ESCAPE '\\')")
        args += [like] * 5
    if actor.strip():
        where.append("actor = ?")
        args.append(actor.strip()[:80])
    cond = (" WHERE " + " AND ".join(where)) if where else ""
    total = db.one(f"SELECT COUNT(*) n FROM audit{cond}", tuple(args))["n"]
    pages = max(1, -(-total // size))
    page = max(1, min(page, pages))
    rows = db.q(f"SELECT * FROM audit{cond} ORDER BY id DESC LIMIT ? OFFSET ?", (*args, size, (page - 1) * size))
    return {"rows": rows, "total": total, "page": page, "pages": pages, "size": size,
            "actors": [r["actor"] for r in db.q("SELECT DISTINCT actor FROM audit WHERE actor IS NOT NULL ORDER BY actor LIMIT 200")]}


def _csv_cell(v):
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s  # neutralise spreadsheet formula injection


def _csv_response(name: str, header: list[str], rows: list[list]) -> StreamingResponse:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(header)
    for r in rows:
        w.writerow([_csv_cell(c) for c in r])
    buf.seek(0)
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": f'attachment; filename="{name}"'})


@app.get("/api/reports/inventory.csv")
def report_inventory(user: dict = Depends(current_user)):
    rows = []
    for d in db.q("SELECT * FROM devices ORDER BY name"):
        i = json.loads(d["info"] or "{}")
        rows.append([d["name"], d["address"], d["os_family"], i.get("os_name"), i.get("os_version"), i.get("manufacturer"), i.get("model"),
                     i.get("serial"), i.get("cpu"), i.get("ram_mb"), d["tags"], d["status"]])
    return _csv_response("inventory.csv", ["name", "address", "os_family", "os", "version", "manufacturer", "model", "serial", "cpu", "ram_mb", "tags", "status"], rows)


@app.get("/api/reports/vulnerabilities.csv")
def report_vulns(user: dict = Depends(current_user)):
    rows = [[r["device_name"], r["kind"], r["ref"], r["severity"], r["cvss"], r["kev"], r["package"], r["installed"], r["fixed"], r["title"], r["status"]]
            for r in db.q("SELECT f.*, d.name device_name FROM findings f JOIN devices d ON d.id=f.device_id ORDER BY d.name, f.severity")]
    return _csv_response("vulnerabilities.csv", ["device", "kind", "id", "severity", "cvss", "known_exploited", "package", "installed", "fixed", "title", "status"], rows)


@app.get("/api/reports/software.csv")
def report_software(user: dict = Depends(current_user)):
    rows = [[r["device"], r["name"], r["version"], r["publisher"]]
            for r in db.q("SELECT d.name device, s.name, s.version, s.publisher FROM software s JOIN devices d ON d.id=s.device_id ORDER BY s.name")]
    return _csv_response("software.csv", ["device", "software", "version", "publisher"], rows)


# =========================================================================== updater / settings
@app.get("/api/update/check")
def update_check(user: dict = Depends(require("admin"))):
    return updater.check()


@app.post("/api/update/apply")
def update_apply(user: dict = Depends(require("admin"))):
    log(user, "update_apply", f"from v{__version__}")
    return updater.apply()


@app.post("/api/update/rollback")
def update_rollback(user: dict = Depends(require("admin"))):
    log(user, "update_rollback")
    return updater.rollback()


@app.get("/api/settings")
def get_settings(user: dict = Depends(require("admin"))):
    # the update source is fixed (ITCENTERAL_REPO is for deployers only) and is never shown or editable in the UI
    return {"portal_enabled": bool(db.get_setting("portal_enabled", False)), "mode": updater.install_mode(), "version": __version__,
            "require_mfa": db.get_setting("require_mfa", "off")}


class PortalToggle(BaseModel):
    enabled: bool


@app.put("/api/settings/portal")
def toggle_portal(body: PortalToggle, user: dict = Depends(require("admin"))):
    db.set_setting("portal_enabled", body.enabled)
    log(user, "portal_toggle", str(body.enabled))
    return {"ok": True}


# =========================================================================== static UI (clean URLs, single-page app)
def _static_file(rel: str):
    """Resolve a request path inside the UI folder only; anything that escapes it (.., absolute paths, NUL) is refused."""
    if not rel or "\x00" in rel or "\\" in rel or rel.startswith("/") or ".." in rel.split("/"):
        return None
    base = os.path.realpath(str(FRONTEND_DIR))
    full = os.path.realpath(os.path.join(base, os.path.normpath(rel)))
    if not full.startswith(base + os.sep):
        return None
    return Path(full) if os.path.isfile(full) else None


def _spa():
    index = _static_file("index.html")
    if not index:
        raise HTTPException(404, "UI not found")
    return FileResponse(index, headers={"Cache-Control": "no-cache"})


@app.get("/docs/{slug}", include_in_schema=False)
@app.get("/docs/{slug}/{rest:path}", include_in_schema=False)
def published_docs(slug: str, rest: str = ""):
    """Published documentation at /docs/<space-name>. Numeric addresses (/docs/3/12) and unknown names are the signed-in app."""
    sp = None if slug.isdigit() else routes_docs.published_space(slug)
    shell = _static_file("docs-public.html")
    if not sp or not shell:
        return _spa()
    headers = {"Cache-Control": "no-cache"}
    if not sp.get("pub_index"):
        headers["X-Robots-Tag"] = "noindex, nofollow"
    return FileResponse(shell, headers=headers)


# --- interface languages: bundled packs in frontend/lang, plus any <data folder>/lang/<code>.json an admin drops in (those win)
_LANG_CODE = re.compile(r"^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})?$")


def _lang_dirs():
    return [DATA_DIR / "lang", Path(os.path.realpath(str(FRONTEND_DIR))) / "lang"]


def _lang_meta(code: str, path: Path):
    try:
        d = json.loads(path.read_text("utf-8"))
        if not isinstance(d, dict) or not isinstance(d.get("strings", {}), dict):
            return None
        return {"code": code, "name": str(d.get("name") or code)[:60], "rtl": bool(d.get("rtl")), "strings": len(d.get("strings") or {})}
    except (OSError, ValueError):
        return None


@app.get("/lang/index.json", include_in_schema=False)
def lang_index():
    out: dict[str, dict] = {}
    for d in reversed(_lang_dirs()):   # bundled first, data-folder packs replace or add
        if d.is_dir():
            for f in sorted(d.glob("*.json")):
                if f.stem != "index" and _LANG_CODE.match(f.stem):
                    m = _lang_meta(f.stem, f)
                    if m:
                        out[f.stem] = m
    for c, pk in plugins.lang_packs().items():     # a plugin may also bring a whole new language
        if c not in out and pk["strings"]:
            out[c] = {"code": c, "name": pk["name"] or c, "rtl": pk["rtl"], "strings": len(pk["strings"])}
    rows = sorted(out.values(), key=lambda m: (m["code"] != "en", m["name"].lower()))
    return JSONResponse(rows, headers={"Cache-Control": "no-cache"})


@app.get("/lang/{code}.json", include_in_schema=False)
def lang_pack(code: str):
    if not _LANG_CODE.match(code):
        raise HTTPException(404, "Not found")
    base = None
    for d in _lang_dirs():
        f = d / f"{code}.json"
        if f.is_file() and _lang_meta(code, f):
            base = json.loads(f.read_text("utf-8"))
            break
    extra = plugins.lang_packs(code).get(code)
    if base is None and not extra:
        raise HTTPException(404, "Not found")
    base = base or {"name": extra["name"] or code, "rtl": extra["rtl"], "strings": {}}
    if extra:   # enabled plugins' and themes' text fills in what the core pack does not have; it can never replace core wording
        base["strings"] = {**extra["strings"], **(base.get("strings") or {})}
    return JSONResponse(base, headers={"Cache-Control": "no-cache"})


@app.get("/{full_path:path}", include_in_schema=False)
def ui(full_path: str):
    if full_path.startswith("api/"):
        raise HTTPException(404, "Not found")
    if full_path in ("index.html", "portal.html", "mobile.html"):  # no .html in the address bar
        return RedirectResponse({"index.html": "/", "portal.html": "/portal", "mobile.html": "/mobile"}[full_path], status_code=308)
    if full_path in ("portal", "mobile"):
        full_path = full_path + ".html"
    f = _static_file(full_path) if full_path else None
    if f and f.name != "index.html":
        mt = "application/manifest+json" if f.suffix == ".webmanifest" else None
        return FileResponse(f, media_type=mt, headers={"Cache-Control": "no-cache"})
    if "." in full_path.rsplit("/", 1)[-1]:
        raise HTTPException(404, "Not found")
    index = _static_file("index.html")
    if not index:
        raise HTTPException(404, "UI not found")
    return FileResponse(index, headers={"Cache-Control": "no-cache"})


def cli() -> None:
    import uvicorn
    kw = {}
    if TLS_CERT and TLS_KEY:
        kw = {"ssl_certfile": TLS_CERT, "ssl_keyfile": TLS_KEY}
    uvicorn.run(app, host=HOST, port=PORT, log_level="info", **kw)
