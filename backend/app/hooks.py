"""Event bus: live UI feed, plugin hooks and signed outgoing webhooks.

`emit(event, payload)` never raises and never blocks the caller: handlers run on a small thread pool and
failures are recorded in the hook log instead of breaking the operation that triggered them.
"""
import hashlib
import hmac
import ipaddress
import json
import logging
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from typing import Callable
from urllib.parse import urlparse

from . import db

logger = logging.getLogger("itcenteral.hooks")

EVENTS = {
    "device.created": "A device was added (manually, by import, discovery or enrolment)",
    "device.updated": "A device was edited",
    "device.deleted": "A device was removed (it becomes unmanaged)",
    "device.discovered": "A new host appeared on the network",
    "device.enrolled": "A phone or tablet enrolled itself with an enrolment link",
    "device.online": "A device became reachable",
    "device.offline": "A device stopped responding",
    "scan.completed": "An inventory or vulnerability scan finished",
    "scan.failed": "A scan failed",
    "finding.critical": "New critical findings were found",
    "compliance.changed": "A device's compliance result changed",
    "ticket.created": "A helpdesk ticket was created",
    "ticket.updated": "A helpdesk ticket was changed",
    "deployment.finished": "A software deployment finished",
    "task.failed": "A background task failed",
    "user.login": "A user signed in",
    "user.mfa": "A user enabled or disabled MFA",
    "docs.saved": "A documentation page was saved",
    "docs.published": "A documentation space was published to a public address",
    "docs.unpublished": "A documentation space was taken offline",
    "cert.expiring": "A device has a certificate that expires soon (or already expired)",
    "backup.failed": "A scheduled server backup failed",
    "gps.location": "A device reported or was given a new location (GPS plugin)",
    "gps.stolen": "A device was marked stolen (GPS plugin)",
    "gps.recovered": "A device was marked recovered (GPS plugin)",
    "workflow.started": "A workflow run started",
    "workflow.finished": "A workflow run finished",
    "workflow.failed": "A workflow run failed, was rejected, timed out or was cancelled",
    "workflow.approval": "A workflow is waiting for someone to approve a step",
    "workflow.notify": "A workflow notification step fired",
    "plugin.changed": "A plugin was enabled, disabled or installed",
}

_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="hook")
_ring: deque = deque(maxlen=500)
_seq = 0
_lock = threading.Lock()
_handlers: dict[str, list[tuple[str, Callable]]] = {}


def subscribe(source: str, event: str, fn: Callable) -> None:
    _handlers.setdefault(event, []).append((source, fn))


def unsubscribe_all(source: str) -> None:
    for ev in list(_handlers):
        _handlers[ev] = [(s, f) for s, f in _handlers[ev] if s != source]


def _log(source: str, event: str, ok: bool, detail: str = "") -> None:
    try:
        db.insert("hook_log", ts=time.time(), source=source, event=event, ok=int(ok), detail=detail[:500])
        db.run("DELETE FROM hook_log WHERE id < (SELECT MAX(id) FROM hook_log) - 500")
    except Exception:  # noqa: BLE001 - logging must never break callers
        logger.debug("hook log write failed", exc_info=True)


def emit(event: str, payload: dict | None = None) -> int:
    """Publish an event. Returns its sequence number (used by the live UI feed)."""
    global _seq
    payload = payload or {}
    with _lock:
        _seq += 1
        seq = _seq
        _ring.append({"id": seq, "ts": time.time(), "event": event, "data": payload})
    for source, fn in list(_handlers.get(event, [])) + list(_handlers.get("*", [])):
        _pool.submit(_call, source, fn, event, payload)
    _pool.submit(_webhooks, event, payload)
    return seq


def events_since(since: int, limit: int = 100) -> dict:
    with _lock:
        items = [e for e in _ring if e["id"] > since][-limit:]
        return {"events": items, "last": _seq}


def _call(source, fn, event, payload) -> None:
    try:
        fn(event, dict(payload))
        _log(source, event, True)
    except Exception as e:  # noqa: BLE001 - a broken plugin must not affect the app
        logger.warning("plugin %s failed on %s: %r", source, event, e)
        _log(source, event, False, type(e).__name__)


# --------------------------------------------------------------------------- webhooks
def validate_url(url: str) -> str:
    u = urlparse(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError("Webhook URL must start with http:// or https://")
    try:
        ip = ipaddress.ip_address(u.hostname)
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            raise ValueError("That address is not allowed for webhooks")
    except ValueError as e:
        if "not allowed" in str(e):
            raise
    return url


def sign(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def _webhooks(event: str, payload: dict) -> None:
    try:
        rows = db.q("SELECT * FROM webhooks WHERE enabled=1")
    except Exception:  # noqa: BLE001
        return
    for h in rows:
        wanted = [x.strip() for x in (h["events"] or "*").split(",") if x.strip()]
        if "*" not in wanted and event not in wanted:
            continue
        _deliver(h, event, payload)


def _deliver(h: dict, event: str, payload: dict) -> None:
    import requests
    from . import security
    body = json.dumps({"event": event, "time": time.time(), "data": payload}, default=str).encode()
    headers = {"Content-Type": "application/json", "User-Agent": "ITCenteral-Webhook", "X-ITCenteral-Event": event}
    try:
        if h.get("secret"):
            headers["X-ITCenteral-Signature"] = sign(security.unseal(h["secret"])["s"], body)
        r = requests.post(h["url"], data=body, headers=headers, timeout=5, allow_redirects=False)
        ok, status = r.status_code < 400, f"HTTP {r.status_code}"
    except Exception as e:  # noqa: BLE001
        ok, status = False, type(e).__name__
    db.update("webhooks", h["id"], last_status=status, last_fired=time.time())
    _log("webhook:" + (h["name"] or str(h["id"])), event, ok, status)
