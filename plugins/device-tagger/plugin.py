"""Adds `os:<family>` to a device's tags when it is created or enrolled. Idempotent; leaves other tags untouched."""
import re

from app import db


def _tag(os_family) -> str | None:
    fam = re.sub(r"[^a-z0-9]+", "", str(os_family or "").lower())[:20]
    return f"os:{fam}" if fam else None


def add_tag(device_id, os_family=None) -> bool:
    d = db.one("SELECT id, os_family, tags FROM devices WHERE id=?", (device_id,))
    if not d:
        return False
    tag = _tag(os_family or d["os_family"])
    have = [t.strip() for t in (d["tags"] or "").split(",") if t.strip()]
    if not tag or tag in have:
        return False
    db.update("devices", d["id"], tags=",".join(have + [tag]))
    return True


def register(api):
    def on_event(event, data):
        ids = [data["device_id"]] if data.get("device_id") else []
        for did in ids:
            if add_tag(did, data.get("os_family")):
                api.logger.info("tagged device %s", did)
    api.on("device.created", on_event)
    api.on("device.enrolled", on_event)
