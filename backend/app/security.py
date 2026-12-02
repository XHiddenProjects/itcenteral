"""Password hashing, JWT sessions, RBAC and the encrypted credential vault."""
import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from typing import Callable

import jwt
from cryptography.fernet import Fernet
from fastapi import Depends, HTTPException, Request

from . import db
from .config import DATA_DIR, SESSION_HOURS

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
    return json.loads(vault().decrypt(blob))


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
def make_token(user: dict) -> str:
    now = int(time.time())
    return jwt.encode({"sub": user["username"], "role": user["role"], "iat": now,
                       "exp": now + SESSION_HOURS * 3600}, jwt_key(), algorithm="HS256")


def current_user(request: Request) -> dict:
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        raise HTTPException(401, "Not authenticated")
    try:
        claims = jwt.decode(auth[7:], jwt_key(), algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(401, "Session expired")
    u = db.one("SELECT * FROM users WHERE username=?", (claims["sub"],))
    if not u or u["disabled"]:
        raise HTTPException(401, "Account disabled")
    u["ip"] = request.client.host if request.client else ""
    return u


def require(role: str) -> Callable:
    need = ROLES[role]

    def dep(user: dict = Depends(current_user)) -> dict:
        if ROLES.get(user["role"], 0) < need:
            raise HTTPException(403, f"Requires {role} role")
        return user
    return dep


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
