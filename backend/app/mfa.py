"""TOTP multi-factor authentication (RFC 6238), one-time backup codes and personal API keys. Stdlib + segno."""
import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

ISSUER = "ITCenteral"
STEP = 30
DIGITS = 6


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _code(secret: str, step: int) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    h = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return str((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 10 ** DIGITS).zfill(DIGITS)


def now_step(t: float | None = None) -> int:
    return int((t if t is not None else time.time()) // STEP)


def verify(secret: str, code: str, last_step: int = 0, t: float | None = None) -> int | None:
    """Return the matched time step (to store as last_step, blocking replay) or None. Accepts +-1 step of clock drift."""
    code = "".join(ch for ch in str(code) if ch.isdigit())
    if len(code) != DIGITS:
        return None
    cur = now_step(t)
    for step in (cur, cur - 1, cur + 1):
        if step > (last_step or 0) and hmac.compare_digest(_code(secret, step), code):
            return step
    return None


def uri(username: str, secret: str) -> str:
    return f"otpauth://totp/{quote(ISSUER)}:{quote(username)}?secret={secret}&issuer={quote(ISSUER)}&digits={DIGITS}&period={STEP}&algorithm=SHA1"


def qr_data_uri(text: str) -> str:
    import segno
    return segno.make(text, error="m").svg_data_uri(scale=5, border=2, dark="#111827", light="#ffffff")


def _h(code: str) -> str:
    return hashlib.sha256(code.strip().lower().replace("-", "").encode()).hexdigest()


def backup_codes(n: int = 10) -> tuple[list[str], list[str]]:
    plain = [f"{secrets.token_hex(2)}-{secrets.token_hex(2)}-{secrets.token_hex(2)}" for _ in range(n)]
    return plain, [_h(c) for c in plain]


def use_backup(code: str, hashed: list[str]) -> list[str] | None:
    """Return the remaining hashes if `code` matches one (single use), else None."""
    h = _h(code)
    for x in hashed:
        if hmac.compare_digest(x, h):
            return [y for y in hashed if y != x]
    return None


# --------------------------------------------------------------------------- API keys ("secret keys")
KEY_PREFIX = "itc_"


def new_api_key() -> tuple[str, str, str]:
    """Returns (full key shown once, display prefix, sha256 stored)."""
    key = KEY_PREFIX + secrets.token_urlsafe(32)
    return key, key[:10], hashlib.sha256(key.encode()).hexdigest()


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()
