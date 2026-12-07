"""Account security (MFA, API keys), per-user preferences and the people directory used for autofill."""
import json
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from . import db, hooks, mfa, security
from .deps import log, now
from .security import current_user, require

router = APIRouter(prefix="/api", tags=["account"])


def _no_key(user: dict) -> None:
    if user.get("via_key"):
        raise HTTPException(403, "Sign in with your password to change account security settings")


# --------------------------------------------------------------------------- MFA
@router.get("/auth/mfa")
def mfa_status(user: dict = Depends(current_user)):
    backups = json.loads(user.get("mfa_backup") or "[]")
    return {"enabled": bool(user.get("mfa_enabled")), "backup_codes_left": len(backups),
            "required": security.mfa_required_for(user) and not user.get("mfa_enabled")}


class PwIn(BaseModel):
    password: str = Field(max_length=200)


@router.post("/auth/mfa/setup")
def mfa_setup(body: PwIn, user: dict = Depends(current_user)):
    _no_key(user)
    if user.get("mfa_enabled"):
        raise HTTPException(409, "MFA is already enabled. Disable it first to enrol a new device.")
    if not security.verify_password(body.password, user["pw_hash"]):
        raise HTTPException(403, "Password incorrect")
    secret = mfa.new_secret()
    db.update("users", user["id"], mfa_secret=security.seal({"s": secret}).decode(), mfa_last_step=0)
    u = mfa.uri(user["username"], secret)
    return {"secret": secret, "uri": u, "qr": mfa.qr_data_uri(u), "issuer": mfa.ISSUER}


class CodeIn(BaseModel):
    code: str = Field(min_length=6, max_length=20)


@router.post("/auth/mfa/enable")
def mfa_enable(body: CodeIn, user: dict = Depends(current_user)):
    _no_key(user)
    if not user.get("mfa_secret"):
        raise HTTPException(400, "Start MFA setup first")
    key = f"mfa:{user['username']}"
    security.throttle_check(key)
    secret = security.unseal(user["mfa_secret"].encode())["s"]
    step = mfa.verify(secret, body.code)
    if step is None:
        security.throttle_fail(key)
        raise HTTPException(400, "That code is not valid. Check the time on your phone and try the next code.")
    security.throttle_clear(key)
    plain, hashed = mfa.backup_codes()
    db.update("users", user["id"], mfa_enabled=1, mfa_backup=json.dumps(hashed), mfa_last_step=step)
    log(user, "mfa_enabled", user["username"])
    hooks.emit("user.mfa", {"user": user["username"], "enabled": True})
    return {"backup_codes": plain, "token": security.make_token(user)}  # fresh full session (clears any enrol-only restriction)


class DisableIn(BaseModel):
    password: str = Field(max_length=200)
    code: str = Field(min_length=6, max_length=20)


def _check_second_factor(user: dict, code: str) -> bool:
    secret = security.unseal(user["mfa_secret"].encode())["s"]
    step = mfa.verify(secret, code, user.get("mfa_last_step") or 0)
    if step is not None:
        db.update("users", user["id"], mfa_last_step=step)
        return True
    rest = mfa.use_backup(code, json.loads(user.get("mfa_backup") or "[]"))
    if rest is not None:
        db.update("users", user["id"], mfa_backup=json.dumps(rest))
        return True
    return False


@router.post("/auth/mfa/disable")
def mfa_disable(body: DisableIn, user: dict = Depends(current_user)):
    _no_key(user)
    if not user.get("mfa_enabled"):
        raise HTTPException(400, "MFA is not enabled")
    key = f"mfa:{user['username']}"
    security.throttle_check(key)
    if not security.verify_password(body.password, user["pw_hash"]) or not _check_second_factor(user, body.code):
        security.throttle_fail(key)
        raise HTTPException(403, "Password or code incorrect")
    db.update("users", user["id"], mfa_enabled=0, mfa_secret=None, mfa_backup=None)
    log(user, "mfa_disabled", user["username"])
    hooks.emit("user.mfa", {"user": user["username"], "enabled": False})
    return {"ok": True}


@router.post("/auth/mfa/backup-codes")
def mfa_new_backup(body: DisableIn, user: dict = Depends(current_user)):
    _no_key(user)
    if not user.get("mfa_enabled"):
        raise HTTPException(400, "MFA is not enabled")
    key = f"mfa:{user['username']}"
    security.throttle_check(key)
    if not security.verify_password(body.password, user["pw_hash"]) or not _check_second_factor(user, body.code):
        security.throttle_fail(key)
        raise HTTPException(403, "Password or code incorrect")
    plain, hashed = mfa.backup_codes()
    db.update("users", user["id"], mfa_backup=json.dumps(hashed))
    log(user, "mfa_backup_regenerated", user["username"])
    return {"backup_codes": plain}


@router.post("/users/{uid}/mfa/reset")
def mfa_admin_reset(uid: int, user: dict = Depends(require("admin"))):
    t = db.one("SELECT username FROM users WHERE id=?", (uid,))
    if not t:
        raise HTTPException(404, "User not found")
    db.update("users", uid, mfa_enabled=0, mfa_secret=None, mfa_backup=None)
    log(user, "mfa_reset", t["username"])
    return {"ok": True}


class MfaPolicy(BaseModel):
    mode: str = Field(pattern=r"^(off|admins|all)$")


@router.put("/settings/mfa-policy")
def mfa_policy(body: MfaPolicy, user: dict = Depends(require("admin"))):
    if body.mode != "off" and not user.get("mfa_enabled"):
        raise HTTPException(400, "Enable MFA on your own account first, so you cannot lock yourself out")
    db.set_setting("require_mfa", body.mode)
    log(user, "mfa_policy", body.mode)
    return {"ok": True}


# --------------------------------------------------------------------------- API keys (secret keys)
class KeyIn(BaseModel):
    name: str = Field(min_length=1, max_length=60)


@router.get("/auth/keys")
def list_keys(user: dict = Depends(current_user)):
    return db.q("SELECT id,name,prefix,created,last_used FROM api_keys WHERE user_id=? ORDER BY id DESC", (user["id"],))


@router.post("/auth/keys")
def create_key(body: KeyIn, user: dict = Depends(current_user)):
    _no_key(user)
    if db.one("SELECT COUNT(*) n FROM api_keys WHERE user_id=?", (user["id"],))["n"] >= 10:
        raise HTTPException(400, "At most 10 keys per user")
    key, prefix, h = mfa.new_api_key()
    kid = db.insert("api_keys", user_id=user["id"], name=body.name, prefix=prefix, key_hash=h, created=now())
    log(user, "api_key_create", body.name)
    return {"id": kid, "key": key, "note": "Copy this key now. It is stored only as a hash and cannot be shown again."}


@router.delete("/auth/keys/{kid}")
def delete_key(kid: int, user: dict = Depends(current_user)):
    db.run("DELETE FROM api_keys WHERE id=? AND user_id=?", (kid, user["id"]))
    log(user, "api_key_delete", str(kid))
    return {"ok": True}


# --------------------------------------------------------------------------- preferences
class Prefs(BaseModel):
    theme: Optional[str] = Field(None, pattern=r"^[a-z0-9\-]{2,30}$")
    mode: Optional[str] = Field(None, pattern=r"^(system|light|dark)$")   # light/dark version for theme-swapper families
    accent: Optional[str] = Field(None, pattern=r"^#[0-9a-fA-F]{6}$")
    density: Optional[str] = Field(None, pattern=r"^(comfortable|compact)$")
    font: Optional[str] = Field(None, pattern=r"^(small|normal|large)$")
    sidebar: Optional[str] = Field(None, pattern=r"^(expanded|collapsed)$")
    lang: Optional[str] = Field(None, pattern=r"^(auto|[a-z]{2,3}(-[A-Za-z]{2,4})?)$")   # interface language ("auto" = follow the browser)


@router.get("/auth/prefs")
def get_prefs(user: dict = Depends(current_user)):
    return db.get_setting(f"prefs:{user['username']}", {}) or {}


@router.put("/auth/prefs")
def put_prefs(body: Prefs, user: dict = Depends(current_user)):
    db.set_setting(f"prefs:{user['username']}", body.model_dump(exclude_none=True))
    return {"ok": True}


# --------------------------------------------------------------------------- people directory (autofill)
@router.get("/people")
def people(q: str = "", user: dict = Depends(current_user)):
    """Names for assignee/requester autofill: users, people already on tickets and (if configured) Active Directory."""
    q = q.strip().lower()[:60]
    seen: dict[str, dict] = {}

    def add(value: str, label: str, kind: str) -> None:
        value = (value or "").strip()
        if value and value.lower() not in seen and (not q or q in value.lower() or q in label.lower()):
            seen[value.lower()] = {"value": value, "label": label, "kind": kind}
    for u in db.q("SELECT username,email FROM users WHERE disabled=0 ORDER BY username"):
        add(u["username"], f"{u['username']}{' · ' + u['email'] if u['email'] else ''}", "user")
    for r in db.q("SELECT DISTINCT requester v FROM tickets WHERE requester<>'' ORDER BY id DESC LIMIT 200"):
        add(r["v"], r["v"], "requester")
    for r in db.q("SELECT DISTINCT assignee v FROM tickets WHERE assignee<>'' ORDER BY id DESC LIMIT 200"):
        add(r["v"], r["v"], "assignee")
    if q and len(q) >= 2 and db.get_setting("ad_config"):
        try:
            from . import ad
            for a in ad.search_users(q, limit=8):
                add(a.get("sam") or "", f"{a.get('name') or a.get('sam')} · {a.get('mail') or 'Active Directory'}", "directory")
        except Exception:  # noqa: BLE001 - a directory outage must not break autofill
            pass
    return list(seen.values())[:30]
