"""Password hashing, JWT sessions, RBAC and the encrypted credential vault."""
import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import threading
import time
from typing import Callable

import jwt
from cryptography.fernet import Fernet, InvalidToken
from fastapi import Depends, HTTPException, Request

from . import db
from .errors import VaultError
from .config import DATA_DIR, SESSION_HOURS

logger = logging.getLogger("itcenteral.security")

ROLES = {"viewer": 1, "technician": 2, "admin": 3}


def _secret_file(name: str, nbytes: int = 32) -> bytes:
    p = DATA_DIR / name
    if not p.exists():
        p.write_bytes(base64.urlsafe_b64encode(secrets.token_bytes(nbytes)))
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass
    return p.read_bytes()


_jwt_key = None
_fernet = None


def jwt_key() -> bytes:
    global _jwt_key
    if _jwt_key is None:
        _jwt_key = _secret_file("jwt.key")
    return _jwt_key


def vault() -> Fernet:
    """Fernet key lives in the data dir (chmod 600). Set ITCENTERAL_VAULT_KEY to supply your own."""
    global _fernet
    if _fernet is None:
        env = os.getenv("ITCENTERAL_VAULT_KEY")
        key = env.encode() if env else _secret_file("vault.key")
        _fernet = Fernet(key)
    return _fernet


def seal(obj: dict) -> bytes:
    return vault().encrypt(json.dumps(obj).encode())


def unseal(blob: bytes) -> dict:
    try:
        return json.loads(vault().decrypt(blob))
    except InvalidToken:
        # A stored secret was sealed with a different vault key (vault.key replaced, data folder restored without it,
        # or ITCENTERAL_VAULT_KEY changed). Say so plainly instead of failing with an internal error.
        logger.error("A stored secret could not be decrypted with the current vault key (%s)", "ITCENTERAL_VAULT_KEY" if os.getenv("ITCENTERAL_VAULT_KEY") else DATA_DIR / "vault.key")
        raise VaultError("A saved secret (a password, key or token) can no longer be read because the encryption key "
                         "(vault.key) is different from the one that saved it. Re-enter it: Active Directory bind password under "
                         "Active Directory → Connection, device logins under Settings → Credentials, webhook secrets under Webhooks. "
                         "For MFA, ask an administrator to reset it. To avoid this, keep vault.key with your database backups.")


# ---------- passwords ----------
def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return f"scrypt$16384$8$1${base64.b64encode(salt).decode()}${base64.b64encode(h).decode()}"


def verify_password(pw: str, stored: str) -> bool:
    try:
        _, n, r, p, salt, h = stored.split("$")
        calc = hashlib.scrypt(pw.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p), dklen=32)
        return hmac.compare_digest(calc, base64.b64decode(h))
    except Exception:
        return False


def check_password_policy(pw: str) -> None:
    if len(pw) < 12:
        raise HTTPException(400, "Password must be at least 12 characters")


# ---------- sessions ----------
def make_token(user: dict, **extra) -> str:
    now = int(time.time())
    return jwt.encode({"sub": user["username"], "role": user["role"], "iat": now,
                       "exp": now + SESSION_HOURS * 3600, **extra}, jwt_key(), algorithm="HS256")


def mfa_challenge_token(user: dict) -> str:
    """Short-lived token proving the password step passed; it is NOT a session."""
    now = int(time.time())
    return jwt.encode({"sub": user["username"], "purpose": "mfa", "iat": now, "exp": now + 300}, jwt_key(), algorithm="HS256")


def read_mfa_challenge(token: str) -> str:
    try:
        c = jwt.decode(token, jwt_key(), algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(401, "Verification expired. Sign in again.")
    if c.get("purpose") != "mfa":
        raise HTTPException(401, "Invalid verification token")
    return c["sub"]


def mfa_required_for(user: dict) -> bool:
    mode = db.get_setting("require_mfa", "off")
    from . import roles
    return (mode == "all") or (mode == "admins" and roles.effective_level(user["role"]) >= 3)


def current_user(request: Request) -> dict:
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        raise HTTPException(401, "Not authenticated")
    tok = auth[7:].strip()
    if tok.startswith("itc_"):  # personal API key
        from . import mfa
        k = db.one("SELECT * FROM api_keys WHERE key_hash=?", (mfa.hash_key(tok),))
        u = db.one("SELECT * FROM users WHERE id=?", (k["user_id"],)) if k else None
        if not u or u["disabled"]:
            raise HTTPException(401, "Invalid API key")
        if time.time() - (k["last_used"] or 0) > 60:
            db.update("api_keys", k["id"], last_used=time.time())
        u["ip"], u["via_key"] = (request.client.host if request.client else ""), True
        return u
    try:
        claims = jwt.decode(tok, jwt_key(), algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(401, "Session expired")
    if claims.get("purpose"):  # e.g. an MFA challenge token must never act as a session
        raise HTTPException(401, "Not authenticated")
    u = db.one("SELECT * FROM users WHERE username=?", (claims["sub"],))
    if not u or u["disabled"]:
        raise HTTPException(401, "Account disabled")
    if claims.get("enroll_only") and not request.url.path.startswith("/api/auth/"):
        raise HTTPException(403, "Multi-factor authentication must be set up before you can continue")
    u["ip"] = request.client.host if request.client else ""
    return u


def require(role: str) -> Callable:
    ROLES[role]  # fail at import time on a typo

    def dep(request: Request, user: dict = Depends(current_user)) -> dict:
        from . import roles
        if not roles.allows(user, role, request.method, request.url.path):
            raise HTTPException(403, f"Requires {role} role" if user["role"] in ROLES else "Your role does not include this privilege")
        return user
    return dep


def rank_ok(user: dict, role: str, request: Request) -> bool:
    """For the few places that check a role inside a handler (built-in roles by rank, custom roles by privilege)."""
    from . import roles
    return roles.allows(user, role, request.method, request.url.path)


# ---------- login throttling ----------
_fail: dict[str, list[float]] = {}
_lock = threading.Lock()


def throttle_check(key: str) -> None:
    with _lock:
        recent = [t for t in _fail.get(key, []) if time.time() - t < 900]
        _fail[key] = recent
        if len(recent) >= 5:
            raise HTTPException(429, "Too many failed attempts. Try again in 15 minutes.")


def throttle_fail(key: str) -> None:
    with _lock:
        _fail.setdefault(key, []).append(time.time())


def throttle_clear(key: str) -> None:
    with _lock:
        _fail.pop(key, None)


def get_credential(cred_id: int | None) -> dict | None:
    if not cred_id:
        return None
    row = db.one("SELECT * FROM credentials WHERE id=?", (cred_id,))
    if not row:
        return None
    data = unseal(row["secret"])
    data["username"] = row["username"]
    data["kind"] = row["kind"]
    return data
