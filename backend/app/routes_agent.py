"""Agent API: the endpoints agents call (authenticated by their own token) and the admin endpoints that manage them."""
import asyncio
import base64
import os
import re
import shutil
import time
from pathlib import Path

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import PlainTextResponse, Response
from pydantic import BaseModel, Field

from . import agent, cleanup, config, db, security
from .deps import dev_or_404, log
from .security import require
from .version import __version__

router = APIRouter(prefix="/api/agent", tags=["agent"])
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._\-]{0,119}")
MAX_BODY = 2_500_000


def _ip(request: Request) -> str:
    return request.client.host if request.client else "?"


def _auth(request: Request, authorization: str | None) -> dict:
    ip = _ip(request)
    tok = (authorization or "")[7:].strip() if (authorization or "").lower().startswith("bearer ") else ""
    d = agent.device_for_token(tok)
    if not d:
        security.throttle_check("agent:" + ip)
        security.throttle_fail("agent:" + ip)
        raise HTTPException(401, "Unknown agent token")
    return d


async def _text(request: Request) -> str:
    raw = b""
    async for chunk in request.stream():
        raw += chunk
        if len(raw) > MAX_BODY:
            raise HTTPException(413, "Too much data")
    return raw.decode("utf-8", "replace")


# --------------------------------------------------------------------------- called by agents
@router.post("/enroll")
async def enroll(request: Request):
    ip = _ip(request)
    security.throttle_check("enroll:" + ip)
    st = agent.parse_kv(await _text(request))
    if not await run_in_threadpool(agent.check_enroll_key, st.get("token", "")):
        security.throttle_fail("enroll:" + ip)
        raise HTTPException(403, "Invalid or expired enrolment key. Download a fresh installer from the Agents page.")
    try:
        res = await run_in_threadpool(agent.enroll, st, ip)
    except agent.UserError as e:
        raise HTTPException(400, str(e))
    db.audit("agent", "agent_enroll", res["name"], f"device {res['device']} ({'new' if res['created'] else 'existing'})", ip)
    if res["created"]:
        from . import ops
        did = res["device"]
        ops.submit("scan:inventory", res["name"], lambda lg: ops.inventory(did, lg), "agent", device_id=did)
    return PlainTextResponse(f"token={res['token']}\ndevice={res['device']}\n")


def _format_job(j: dict) -> str:
    payload = base64.b64encode((j["payload"] or "").encode("utf-8")).decode()
    return f"job={j['id']}\nkind={j['kind']}\ntimeout={j['timeout']}\n---\n{payload}"


@router.post("/poll")
async def poll(request: Request, wait: int = 20, authorization: str | None = Header(None)):
    d = await run_in_threadpool(_auth, request, authorization)
    st = agent.parse_kv(await _text(request))
    await run_in_threadpool(agent.touch, d, st, _ip(request))
    ver = request.headers.get("x-agent-version", "")
    if ver and ver != __version__ and db.get_setting("agent_autoupdate", True):
        have = await run_in_threadpool(db.one, "SELECT 1 FROM agent_jobs WHERE device_id=? AND kind='update' AND status IN ('queued','sent') AND created>?", (d["id"], time.time() - 3600))
        if not have:
            await run_in_threadpool(agent.enqueue, d["id"], "update", "", 120, "system", 600)
    if d.get("cleanup_done") is None or d.get("cleanup_done") == 0:
        have = await run_in_threadpool(db.one, "SELECT 1 FROM agent_jobs WHERE device_id=? AND kind='cleanup' AND status IN ('queued','sent')", (d["id"],))
        if not have:
            await run_in_threadpool(agent.enqueue, d["id"], "cleanup", cleanup.device_script(d["os_family"]), 120, "system", 86400)
    end = time.monotonic() + max(0, min(wait, 25))
    while True:
        j = await run_in_threadpool(agent.claim, d["id"])
        if j:
            return PlainTextResponse(_format_job(j))
        if time.monotonic() >= end:
            return Response(status_code=204)
        await asyncio.sleep(1)


@router.post("/result/{job_id}")
async def result(job_id: int, request: Request, rc: int = 1, authorization: str | None = Header(None)):
    d = await run_in_threadpool(_auth, request, authorization)
    body = await _text(request)
    j = await run_in_threadpool(db.one, "SELECT kind FROM agent_jobs WHERE id=? AND device_id=?", (job_id, d["id"]))
    ok = await run_in_threadpool(agent.finish, job_id, d["id"], rc, body)
    if ok and j and j["kind"] == "cleanup":
        await run_in_threadpool(db.update, "devices", d["id"], cleanup_done=1 if rc == 0 else 2)   # once only: a failure is not retried
    if ok and j and j["kind"] == "uninstall":
        await run_in_threadpool(db.update, "devices", d["id"], agent_token_hash=None, agent_version=None, status="offline")
    return PlainTextResponse("ok" if ok else "ignored")


@router.post("/beat/{job_id}")
async def beat(job_id: int, request: Request, authorization: str | None = Header(None)):
    """Sent every 15 s by an agent that is running a job, with the end of the output so far."""
    d = await run_in_threadpool(_auth, request, authorization)
    body = await _text(request)
    ok = await run_in_threadpool(agent.beat, job_id, d["id"], body)
    return PlainTextResponse("ok" if ok else "stop")


@router.get("/update/{os_key}")
def update(os_key: str, request: Request, authorization: str | None = Header(None)):
    _auth(request, authorization)
    if os_key not in agent.OS_KEYS:
        raise HTTPException(404, "Unknown operating system")
    return PlainTextResponse(agent.agent_source(os_key))


@router.get("/download/{job_id}/{name}")
async def download(job_id: int, name: str, request: Request, authorization: str | None = Header(None)):
    """A restore job fetches the archive it was queued for (sealed archives are decrypted on the fly)."""
    from fastapi.responses import StreamingResponse
    from . import backups
    d = await run_in_threadpool(_auth, request, authorization)
    j = await run_in_threadpool(db.one, "SELECT file FROM agent_jobs WHERE id=? AND device_id=? AND kind='restore' AND status='sent'", (job_id, d["id"]))
    if not j or not j["file"]:
        raise HTTPException(403, "No restore job is waiting for a download")
    key, _, fname = j["file"].partition("/")
    try:
        backups.file_path(key, fname)
    except agent.UserError:
        raise HTTPException(404, "Backup not found")
    return StreamingResponse(backups.download_stream(key, fname), media_type="application/octet-stream")


def upload_dir(device_id: int) -> Path:
    return Path(config.DATA_DIR) / "agent-uploads" / str(int(device_id))


@router.put("/upload/{job_id}/{name}")
async def upload(job_id: int, name: str, request: Request, authorization: str | None = Header(None)):
    """Stream a file (a backup) from the agent to this server. The job must be running on that device."""
    d = await run_in_threadpool(_auth, request, authorization)
    if not NAME_RE.fullmatch(name):
        raise HTTPException(400, "Invalid file name")
    j = await run_in_threadpool(db.one, "SELECT id FROM agent_jobs WHERE id=? AND device_id=? AND status='sent'", (job_id, d["id"]))
    if not j:
        raise HTTPException(403, "No running job for this upload")
    folder = upload_dir(d["id"])
    folder.mkdir(parents=True, exist_ok=True)
    if shutil.disk_usage(folder).free < 1 << 30:
        raise HTTPException(507, "The server is almost out of disk space")
    base = os.path.realpath(str(folder))
    dest = os.path.realpath(os.path.join(base, name))
    if not dest.startswith(base + os.sep):
        raise HTTPException(400, "Invalid file name")
    part = dest + ".part"
    size = 0
    with open(part, "wb") as fh:
        async for chunk in request.stream():
            size += len(chunk)
            if shutil.disk_usage(base).free < 256 << 20:
                fh.close()
                if os.path.exists(part):
                    os.unlink(part)
                raise HTTPException(507, "The server ran out of disk space")
            await run_in_threadpool(fh.write, chunk)
    os.replace(part, dest)
    return PlainTextResponse(f"stored {size}")


# --------------------------------------------------------------------------- admin
def _row(d: dict) -> dict:
    return {"id": d["id"], "name": d["name"], "address": d["address"], "os_family": d["os_family"], "status": d["status"],
            "version": d.get("agent_version"), "last_seen": d.get("agent_seen"), "online": agent.online(d),
            "outdated": bool(d.get("agent_version")) and d["agent_version"] != __version__}


@router.get("")
def overview(user: dict = Depends(require("technician"))):
    from . import routes_admin
    devs = [_row(d) for d in db.q("SELECT * FROM devices WHERE agent_token_hash IS NOT NULL ORDER BY name")]
    pin = agent.tls_pin()
    bare = db.q("SELECT id,name,address,os_family FROM devices WHERE agent_token_hash IS NULL AND os_family NOT IN ('android','ios') ORDER BY name")
    return {"version": __version__, "server": routes_admin.public_base(), "agents": devs, "without_agent": bare,
            "keys": len(agent._keys()), "tls": bool(config.TLS_CERT and config.TLS_KEY), "pinned": bool(pin["cert_sha256"]),
            "autoupdate": bool(db.get_setting("agent_autoupdate", True))}


class InstallerIn(BaseModel):
    os: str = Field(pattern="^(windows|linux|macos)$")
    days: float = Field(2, ge=0.04, le=90)
    server: str = Field("", max_length=300)


@router.post("/installer")
def installer(body: InstallerIn, user: dict = Depends(require("admin"))):
    from . import routes_admin
    server = (body.server or routes_admin.public_base()).rstrip("/")
    if not re.fullmatch(r"https?://[A-Za-z0-9.\-\[\]:]+(/[A-Za-z0-9._\-/]*)?", server):
        raise HTTPException(400, "Server address must look like https://host:8787")
    key = agent.new_enroll_key(body.days, f"{body.os} installer", user["username"])
    name, text = agent.installer(body.os, server, key)
    log(user, "agent_installer", body.os, f"valid {body.days:g} days")
    return Response(text, media_type="application/octet-stream", headers={"Content-Disposition": f'attachment; filename="{name}"', "X-Filename": name})


@router.delete("/keys")
def revoke(user: dict = Depends(require("admin"))):
    agent.revoke_enroll_keys()
    log(user, "agent_keys_revoked")
    return {"ok": True}


class AutoIn(BaseModel):
    autoupdate: bool


@router.put("/settings")
def settings(body: AutoIn, user: dict = Depends(require("admin"))):
    db.set_setting("agent_autoupdate", body.autoupdate)
    log(user, "agent_settings", "autoupdate", str(body.autoupdate))
    return {"ok": True}


@router.post("/{dev_id}/update")
def update_one(dev_id: int, user: dict = Depends(require("admin"))):
    d = dev_or_404(dev_id)
    agent.enqueue(d["id"], "update", "", 120, user["username"], ttl=3600)
    log(user, "agent_update", d["name"])
    return {"ok": True}


@router.get("/{dev_id}/log")
def agent_log(dev_id: int, user: dict = Depends(require("admin"))):
    """The last lines of the agent's own diagnostic log (agent.log), read through the agent."""
    d = dev_or_404(dev_id)
    if d["os_family"] == "windows":
        script = "$f = 'C:\\ProgramData\\ITCenteral\\agent\\agent.log'; if (Test-Path $f) { Get-Content -Tail 300 -Encoding UTF8 $f } else { 'No agent.log yet.' }"
    else:
        script = "for f in /opt/itcenteral/agent.log /usr/local/itcenteral/agent.log; do [ -f \"$f\" ] && { tail -n 300 \"$f\"; exit 0; }; done; echo 'No agent.log yet.'"
    r = agent.run(d, script, timeout=30, actor=user["username"])
    log(user, "agent_log_view", d["name"])
    return {"device": d["name"], "text": (r.out or r.err or "").strip()[-30000:]}


@router.post("/{dev_id}/remove")
def remove_one(dev_id: int, user: dict = Depends(require("admin"))):
    d = dev_or_404(dev_id)
    agent.enqueue(d["id"], "uninstall", "", 120, user["username"], ttl=3600)
    log(user, "agent_remove", d["name"])
    return {"ok": True}


@router.post("/{dev_id}/revoke")
def revoke_one(dev_id: int, user: dict = Depends(require("admin"))):
    """Cut an agent off at once (lost or compromised machine). It can enrol again with a fresh installer."""
    d = dev_or_404(dev_id)
    db.update("devices", d["id"], agent_token_hash=None, status="offline")
    db.run("UPDATE agent_jobs SET status='expired', finished=? WHERE device_id=? AND status IN ('queued','sent')", (time.time(), d["id"]))
    log(user, "agent_revoke", d["name"])
    return {"ok": True}


class MobileProfileIn(BaseModel):
    server: str = Field("", max_length=300)
    hours: int = Field(24, ge=1, le=168)


@router.post("/mobile-profile")
def mobile_profile(body: MobileProfileIn, user: dict = Depends(require("admin"))):
    """iOS / iPadOS: a configuration profile that puts the ITCenteral check-in app (a web clip) on the home screen and enrols the device."""
    import uuid
    from xml.sax.saxutils import escape
    from . import routes_admin
    link = routes_admin.mobile_link(routes_admin.MobileLinkIn(server=body.server or routes_admin.public_base(), hours=body.hours), user)
    xml = ('<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
           '<plist version="1.0"><dict>\n<key>PayloadContent</key><array><dict>\n'
           '<key>FullScreen</key><true/><key>IsRemovable</key><true/><key>Label</key><string>ITCenteral</string>\n'
           f'<key>URL</key><string>{escape(link["url"])}</string>\n'
           '<key>PayloadType</key><string>com.apple.webClip.managed</string><key>PayloadVersion</key><integer>1</integer>\n'
           f'<key>PayloadIdentifier</key><string>com.itcenteral.webclip</string><key>PayloadUUID</key><string>{uuid.uuid4()}</string>\n'
           '<key>PayloadDisplayName</key><string>ITCenteral</string></dict></array>\n'
           '<key>PayloadDisplayName</key><string>ITCenteral enrolment</string><key>PayloadIdentifier</key><string>com.itcenteral.profile</string>\n'
           f'<key>PayloadType</key><string>Configuration</string><key>PayloadUUID</key><string>{uuid.uuid4()}</string><key>PayloadVersion</key><integer>1</integer>\n'
           '</dict></plist>\n')
    log(user, "agent_installer", "ios", f"valid {body.hours} h")
    return Response(xml, media_type="application/x-apple-aspen-config", headers={"Content-Disposition": 'attachment; filename="itcenteral-ios.mobileconfig"',
                                                                                  "X-Filename": "itcenteral-ios.mobileconfig"})
