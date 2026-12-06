"""Shared input validation. Mirrors the browser rules in frontend/core.js and portal.js so both sides agree."""
import re

_LOCAL = re.compile(r"^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*$")
_LABEL = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


def valid_email(v: str) -> bool:
    """One address, ASCII, a dotted domain, a 2+ letter ending (no spaces, no display names, no header injection)."""
    if not isinstance(v, str) or len(v) > 254 or v != v.strip() or v.count("@") != 1:
        return False
    local, domain = v.split("@")
    if not local or len(local) > 64 or not _LOCAL.match(local):
        return False
    labels = domain.split(".")
    return len(labels) >= 2 and all(_LABEL.match(x) for x in labels) and bool(re.match(r"^[A-Za-z]{2,}$", labels[-1]))


def require_email(v: str) -> str:
    from .errors import UserError
    if not valid_email(v):
        raise UserError("Enter a valid email address, for example name@company.com")
    return v
