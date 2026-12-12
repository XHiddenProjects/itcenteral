"""Remembers which documentation pages were saved. Only ids and times are stored; titles are looked up when shown, so a
renamed or newly restricted page never leaks through this list."""
import time

from app import db
from app.routes_docs import can_see

KEEP = 60
PER = 10


def record(api, page_id, new, ts=None) -> None:
    items = [i for i in (api.get("recent") or []) if i.get("page_id") != page_id]
    items.insert(0, {"page_id": int(page_id), "new": bool(new), "ts": ts or time.time()})
    api.set("recent", items[:KEEP])


def visible(api, user, limit=KEEP) -> list[dict]:
    out = []
    for i in api.get("recent") or []:
        p = db.one("SELECT * FROM doc_pages WHERE id=?", (i["page_id"],))
        s = db.one("SELECT * FROM doc_spaces WHERE id=?", (p["space_id"],)) if p else None
        if not p or not s or p.get("pw_hash") or s.get("pw_hash") or not can_see(user, s, p):
            continue  # password-protected pages are left out too: they need their own unlock
        out.append({"page_id": p["id"], "space_id": s["id"], "title": p["title"], "space": s["name"], "new": i["new"], "ts": i["ts"]})
        if len(out) >= limit:
            break
    return out


def register(api):
    def on_event(event, data):
        if data.get("page_id"):
            record(api, data["page_id"], data.get("new"))
    api.on("docs.saved", on_event)
    def listing(ctx):
        rows = visible(api, ctx["user"])
        try:
            page = max(1, int(ctx["query"].get("page", 1)))
        except (TypeError, ValueError):
            page = 1
        return {"pages": rows[(page - 1) * PER:page * PER], "total": len(rows), "page": page, "per": PER}

    api.route("GET", "recent", listing, "viewer")
