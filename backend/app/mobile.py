"""Android and iOS compliance (MDM-style) from device-reported posture.

Phones and tablets cannot be reached over SSH/WinRM. They report their posture through the check-in API
(`POST /api/mobile/checkin` with the device's enrolment token), which an EMM/MDM export, a script or a
managed-config app can call; an administrator can also edit the posture by hand. ITCenteral then scores
the device against the checks below. It does not push commands to phones: no APNs/FCM, no remote lock or wipe.
"""
import datetime as dt
import hashlib
import secrets
import time
from typing import Optional

from pydantic import BaseModel, Field

from . import db

MOBILE_FAMILIES = ("android", "ios")
TOKEN_PREFIX = "mdt_"


class Posture(BaseModel):
    """Everything is optional: a check whose fact is missing reports 'unknown' instead of failing."""
    os_version: Optional[str] = Field(None, max_length=40)
    security_patch: Optional[str] = Field(None, max_length=20, description="Android security patch level, YYYY-MM-DD")
    model: Optional[str] = Field(None, max_length=80)
    manufacturer: Optional[str] = Field(None, max_length=60)
    serial: Optional[str] = Field(None, max_length=64)
    owner: Optional[str] = Field(None, max_length=80)
    ownership: Optional[str] = Field(None, pattern=r"^(corporate|byod)$")
    wifi_mac: Optional[str] = Field(None, max_length=17)
    passcode_set: Optional[bool] = None
    encrypted: Optional[bool] = None
    jailbroken: Optional[bool] = Field(None, description="Rooted (Android) or jailbroken (iOS)")
    lock_timeout_s: Optional[int] = Field(None, ge=0, le=86400)
    biometric: Optional[bool] = None
    auto_updates: Optional[bool] = None
    find_my: Optional[bool] = Field(None, description="iOS Find My / Android Find Hub enabled")
    supervised: Optional[bool] = None
    mdm_enrolled: Optional[bool] = None
    play_protect: Optional[bool] = None
    unknown_sources: Optional[bool] = Field(None, description="Android: installing from unknown sources allowed")
    developer_mode: Optional[bool] = Field(None, description="Android developer options / USB debugging on")
    vpn_active: Optional[bool] = None


def _b(v):
    return "unknown" if v is None else ("pass" if v else "fail")


def _min_version(fam: str) -> int:
    return int(db.get_setting(f"mobile_min_{fam}", 17 if fam == "ios" else 13) or 0)


def _major(v: str | None) -> int | None:
    try:
        return int(str(v).split(".")[0])
    except (TypeError, ValueError):
        return None


def _os_ok(fam):
    def f(i, s):
        m, need = _major(i.get("os_version")), _min_version(fam)
        if m is None:
            return "unknown", "OS version not reported"
        return ("pass" if m >= need else "fail"), f"{i.get('os_version')} (minimum supported: {need})"
    return f


def _patch(i, s):
    p = s.get("security_patch") or i.get("security_patch")
    if not p:
        return "unknown", "Security patch level not reported"
    try:
        age = (dt.date.today() - dt.date.fromisoformat(p[:10])).days
    except ValueError:
        return "unknown", "Unreadable patch date"
    limit = int(db.get_setting("mobile_patch_days", 90) or 90)
    return ("pass" if age <= limit else "fail"), f"Patch level {p} ({age} days old, limit {limit})"


def _lock(i, s):
    t = s.get("lock_timeout_s")
    if t is None:
        return "unknown", "Auto-lock not reported"
    return ("pass" if t <= 300 else "fail"), f"Locks after {t // 60} min {t % 60} s" if t else "Never locks"


def _checkin(i, s):
    t = i.get("last_checkin")
    if not t:
        return "fail", "Never checked in"
    days = (time.time() - t) / 86400
    return ("pass" if days <= 7 else "fail"), f"Last check-in {days:.0f} day(s) ago"


# id -> (family, title, severity, evaluator(info, sec), remediation). Phones cannot be remediated remotely.
CHECKS = {
    "IOS-PASSCODE": ("ios", "Passcode set", "high", lambda i, s: (_b(s.get("passcode_set")), ""), None),
    "IOS-JB": ("ios", "Not jailbroken", "high", lambda i, s: (_b(None if s.get("jailbroken") is None else not s["jailbroken"]), ""), None),
    "IOS-OS": ("ios", "Supported iOS version", "high", _os_ok("ios"), None),
    "IOS-LOCK": ("ios", "Auto-lock within 5 minutes", "medium", _lock, None),
    "IOS-FINDMY": ("ios", "Find My enabled", "low", lambda i, s: (_b(s.get("find_my")), ""), None),
    "IOS-AUTOUPD": ("ios", "Automatic updates on", "low", lambda i, s: (_b(s.get("auto_updates")), ""), None),
    "IOS-MDM": ("ios", "Enrolled in an MDM", "low", lambda i, s: (_b(s.get("mdm_enrolled")), ""), None),
    "IOS-CHECKIN": ("ios", "Reported within 7 days", "medium", _checkin, None),
    "AND-PASSCODE": ("android", "Screen lock set", "high", lambda i, s: (_b(s.get("passcode_set")), ""), None),
    "AND-ENC": ("android", "Device storage encrypted", "high", lambda i, s: (_b(s.get("encrypted")), ""), None),
    "AND-ROOT": ("android", "Not rooted", "high", lambda i, s: (_b(None if s.get("jailbroken") is None else not s["jailbroken"]), ""), None),
    "AND-OS": ("android", "Supported Android version", "medium", _os_ok("android"), None),
    "AND-PATCH": ("android", "Security patch is recent", "high", _patch, None),
    "AND-PLAYPROTECT": ("android", "Play Protect enabled", "medium", lambda i, s: (_b(s.get("play_protect")), ""), None),
    "AND-UNKNOWN": ("android", "Unknown-source installs blocked", "medium", lambda i, s: (_b(None if s.get("unknown_sources") is None else not s["unknown_sources"]), ""), None),
    "AND-DEVOPT": ("android", "Developer options / USB debugging off", "low", lambda i, s: (_b(None if s.get("developer_mode") is None else not s["developer_mode"]), ""), None),
    "AND-LOCK": ("android", "Auto-lock within 5 minutes", "medium", _lock, None),
    "AND-CHECKIN": ("android", "Reported within 7 days", "medium", _checkin, None),
}


def new_token() -> tuple[str, str]:
    t = TOKEN_PREFIX + secrets.token_urlsafe(24)
    return t, hashlib.sha256(t.encode()).hexdigest()


def hash_token(t: str) -> str:
    return hashlib.sha256(t.encode()).hexdigest()


def apply_posture(device: dict, p: Posture) -> None:
    """Merge reported facts into the device record (info + security)."""
    import json
    info, sec = json.loads(device.get("info") or "{}"), json.loads(device.get("security") or "{}")
    facts = p.model_dump(exclude_none=True)
    for k in ("os_version", "model", "manufacturer", "serial", "owner", "ownership", "security_patch"):
        if k in facts:
            info[k] = facts[k]
    if "wifi_mac" in facts:
        from .names import norm_mac
        info["mac"] = norm_mac(facts["wifi_mac"])
    info["os_name"] = f"{'iOS' if device['os_family'] == 'ios' else 'Android'} {info.get('os_version', '')}".strip()
    info["last_checkin"] = time.time()
    for k in ("passcode_set", "encrypted", "jailbroken", "lock_timeout_s", "biometric", "auto_updates", "find_my", "supervised",
              "mdm_enrolled", "play_protect", "unknown_sources", "developer_mode", "vpn_active", "security_patch"):
        if k in facts:
            sec[k] = facts[k]
    now = time.time()
    db.update("devices", device["id"], info=json.dumps(info), security=json.dumps(sec), status="online", last_seen=now, last_scan=now,
              last_error=None)
