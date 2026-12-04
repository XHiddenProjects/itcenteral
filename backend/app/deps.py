"""Small helpers shared by main.py and the router modules."""
import time

from fastapi import HTTPException

from . import db


def now() -> float:
    return time.time()


def log(user: dict, action: str, target: str = "", detail: str = "") -> None:
    db.audit(user["username"], action, target, detail, user.get("ip", ""))


def dev_or_404(dev_id: int) -> dict:
    d = db.one("SELECT * FROM devices WHERE id=?", (dev_id,))
    if not d:
        raise HTTPException(404, "Device not found")
    return d
