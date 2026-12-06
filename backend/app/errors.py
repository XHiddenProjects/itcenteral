"""Error types whose text is safe to show to users, plus a classifier for everything else.

Library/unexpected exception text is never returned to clients (it can leak paths and internals).
Instead `diagnose()` maps an exception to a fixed code, a plain-English explanation and a hint, and
writes the full traceback to the server log under a short reference id that users can quote.
"""
import json
import logging
import secrets
import socket
import sqlite3

logger = logging.getLogger("itcenteral.errors")


class PublicError(Exception):
    """An error whose message is written for end users."""


class UserError(ValueError, PublicError):
    pass


class VaultError(UserError):
    """A stored secret cannot be decrypted, almost always because the vault key is not the one that sealed it."""


class Reported(PublicError):
    """A failure that was already diagnosed and logged; its text is the final user-facing message."""


def public_message(e: BaseException) -> str:
    return str(e) if isinstance(e, PublicError) else "Unexpected error (details are in the server log)"


def new_ref() -> str:
    return secrets.token_hex(3)


def diagnose(e: BaseException, context: str = "") -> dict:
    """Classify an exception. Returns {ref, code, message, hint}; every string is a fixed, safe literal."""
    ref = new_ref()
    logger.error("[%s] %s failed", ref, context or "operation", exc_info=(type(e), e, e.__traceback__))
    if isinstance(e, PublicError):
        return {"ref": ref, "code": "E-USER", "message": str(e),
                "hint": "Check the device address, credential and that the management port is reachable."}
    if isinstance(e, (json.JSONDecodeError, AttributeError, KeyError, IndexError, TypeError, UnicodeError)):
        return {"ref": ref, "code": "E-PARSE", "message": "The host answered, but its data could not be understood.",
                "hint": "The target may have an unusual shell or locale. Open Settings > Logs and search for this reference."}
    if isinstance(e, (socket.timeout, TimeoutError)):
        return {"ref": ref, "code": "E-TIMEOUT", "message": "The operation timed out.",
                "hint": "Check the network path and firewall, then retry."}
    if isinstance(e, (ConnectionError, OSError)):
        return {"ref": ref, "code": "E-NET", "message": "A network or file-system error occurred.",
                "hint": "Check connectivity and that the target accepts connections."}
    if isinstance(e, sqlite3.Error):
        return {"ref": ref, "code": "E-DB", "message": "The ITCenteral database reported a problem.",
                "hint": "Check free disk space and permissions on the data folder."}
    return {"ref": ref, "code": "E-INTERNAL", "message": "An unexpected error occurred.",
            "hint": "Open Settings > Logs and search for this reference."}


def describe(d: dict) -> str:
    return f"[{d['code']}] {d['message']} Hint: {d['hint']} (ref {d['ref']})"
