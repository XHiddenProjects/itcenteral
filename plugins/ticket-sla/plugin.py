"""Lists open tickets that have been waiting longer than their priority's target. Read-only."""
import time

from app import db
from app.errors import UserError

PER = 10
DEFAULTS = {"urgent": 4, "high": 8, "normal": 24, "low": 72}


def targets(api) -> dict:
    saved = api.get("targets") or {}
    out = {}
    for k, v in DEFAULTS.items():
        try:
            out[k] = max(1, min(24 * 90, int(saved.get(k, v))))
        except (TypeError, ValueError):
            out[k] = v
    return out


def overdue(api, now=None) -> list[dict]:
    now = now or time.time()
    t = targets(api)
    rows = db.q("SELECT id, title, priority, status, assignee, created FROM tickets WHERE status NOT IN ('closed','resolved') ORDER BY created")
    out = []
    for r in rows:
        limit = t.get(r["priority"] or "normal", t["normal"])
        age = (now - (r["created"] or now)) / 3600
        if age > limit:
            out.append({**r, "age_hours": round(age, 1), "target_hours": limit, "over_by_hours": round(age - limit, 1)})
    return sorted(out, key=lambda x: -x["over_by_hours"])


def register(api):
    def listing(ctx):
        rows = overdue(api)
        try:
            page = max(1, int(ctx["query"].get("page", 1)))
        except (TypeError, ValueError):
            page = 1
        return {"tickets": rows[(page - 1) * PER:page * PER], "total": len(rows), "page": page, "per": PER, "targets": targets(api)}

    def save(ctx):
        body = ctx.get("body") or {}
        cur = targets(api)
        for k in DEFAULTS:
            if k in body:
                try:
                    n = int(body[k])
                except (TypeError, ValueError):
                    raise UserError(f"{k} must be a whole number of hours")
                if not 1 <= n <= 24 * 90:
                    raise UserError(f"{k} must be between 1 and {24 * 90} hours")
                cur[k] = n
        api.set("targets", cur)
        return {"targets": cur}

    api.route("GET", "overdue", listing, "viewer")
    api.route("POST", "targets", save, "admin")
