"""Documentation builder: spaces, nested pages, version history, optional password protection."""
import json
import time
from typing import Literal, Optional

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from . import db, hooks, security
from .deps import log, now
from .security import current_user, require

router = APIRouter(prefix="/api/docs", tags=["docs"])

EDITORS = ("markdown", "blocks", "diagram")
DEFAULT_SETTINGS = {
    "default_editor": "markdown", "editors": list(EDITORS), "allow_protection": True, "unlock_minutes": 30,
    "min_password_length": 8, "mermaid_theme": "default", "allow_export": True, "protect_new_spaces": False,
    "versions_kept": 30, "autosave": True,
}


def settings() -> dict:
    s = dict(DEFAULT_SETTINGS)
    s.update(db.get_setting("docs_settings", {}) or {})
    return s


# --------------------------------------------------------------------------- unlock tokens
def _make_unlock(user: dict, kind: str, ident: int) -> tuple[str, int]:
    mins = int(settings()["unlock_minutes"])
    exp = int(time.time()) + mins * 60
    return jwt.encode({"sub": user["username"], "purpose": "doc", "k": kind, "i": ident, "exp": exp},
                      security.jwt_key(), algorithm="HS256"), exp


def _unlocked(request: Request, user: dict, kind: str, ident: int) -> bool:
    for tok in (request.headers.get("x-doc-unlock") or "").split(","):
        tok = tok.strip()
        if not tok:
            continue
        try:
            c = jwt.decode(tok, security.jwt_key(), algorithms=["HS256"])
        except jwt.PyJWTError:
            continue
        if c.get("purpose") == "doc" and c.get("sub") == user["username"] and c.get("k") == kind and c.get("i") == ident:
            return True
    return False


def _locked(detail: str) -> HTTPException:
    return HTTPException(423, detail)


def _space(sid: int) -> dict:
    s = db.one("SELECT * FROM doc_spaces WHERE id=?", (sid,))
    if not s:
        raise HTTPException(404, "Space not found")
    return s


def _page(pid: int) -> dict:
    p = db.one("SELECT * FROM doc_pages WHERE id=?", (pid,))
    if not p:
        raise HTTPException(404, "Page not found")
    return p


def _require_access(request: Request, user: dict, space: dict, page: dict | None = None) -> None:
    if space["pw_hash"] and not _unlocked(request, user, "space", space["id"]):
        raise _locked("This space is password protected")
    if page and page["pw_hash"] and not _unlocked(request, user, "page", page["id"]):
        raise _locked("This page is password protected")


def _check_pw(pw: str | None) -> str:
    s = settings()
    if not s["allow_protection"]:
        raise HTTPException(400, "Password protection is turned off in the documentation settings")
    if not pw or len(pw) < int(s["min_password_length"]):
        raise HTTPException(400, f"Password must be at least {s['min_password_length']} characters")
    return security.hash_password(pw)


def _pub_space(s: dict) -> dict:
    n = db.one("SELECT COUNT(*) n FROM doc_pages WHERE space_id=?", (s["id"],))["n"]
    return {"id": s["id"], "name": s["name"], "description": s["description"], "icon": s["icon"], "editor": s["editor"],
            "protected": bool(s["pw_hash"]), "pages": n, "updated": s["updated"]}


# --------------------------------------------------------------------------- settings
@router.get("/settings")
def get_settings(user: dict = Depends(current_user)):
    return settings()


class DocSettings(BaseModel):
    default_editor: Literal["markdown", "blocks", "diagram"] = "markdown"
    editors: list[Literal["markdown", "blocks", "diagram"]] = Field(min_length=1)
    allow_protection: bool = True
    unlock_minutes: int = Field(30, ge=1, le=1440)
    min_password_length: int = Field(8, ge=4, le=128)
    mermaid_theme: Literal["default", "dark", "forest", "neutral"] = "default"
    allow_export: bool = True
    protect_new_spaces: bool = False
    versions_kept: int = Field(30, ge=1, le=200)
    autosave: bool = True


@router.put("/settings")
def put_settings(body: DocSettings, user: dict = Depends(require("admin"))):
    d = body.model_dump()
    if d["default_editor"] not in d["editors"]:
        raise HTTPException(400, "The default editor must be one of the enabled editors")
    db.set_setting("docs_settings", d)
    log(user, "docs_settings")
    return d


# --------------------------------------------------------------------------- spaces
class SpaceIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    description: str = Field("", max_length=300)
    icon: str = Field("book", max_length=20, pattern=r"^[a-z\-]+$")
    editor: Literal["markdown", "blocks", "diagram"] = "markdown"
    password: Optional[str] = Field(None, max_length=200)
    remove_password: bool = False


@router.get("/spaces")
def spaces(user: dict = Depends(current_user)):
    return [_pub_space(s) for s in db.q("SELECT * FROM doc_spaces ORDER BY name COLLATE NOCASE")]


@router.post("/spaces")
def add_space(body: SpaceIn, user: dict = Depends(require("technician"))):
    if settings()["protect_new_spaces"] and not body.password:
        raise HTTPException(400, "New spaces must be password protected (documentation settings)")
    sid = db.insert("doc_spaces", name=body.name, description=body.description, icon=body.icon, editor=body.editor,
                    pw_hash=_check_pw(body.password) if body.password else None, created=now(), updated=now())
    log(user, "docs_space_create", body.name)
    return {"id": sid}


@router.put("/spaces/{sid}")
def edit_space(sid: int, body: SpaceIn, request: Request, user: dict = Depends(require("technician"))):
    s = _space(sid)
    _require_access(request, user, s)
    vals = dict(name=body.name, description=body.description, icon=body.icon, editor=body.editor, updated=now())
    if body.remove_password:
        if settings()["protect_new_spaces"]:
            raise HTTPException(400, "Spaces must stay protected (documentation settings)")
        vals["pw_hash"] = None
    elif body.password:
        vals["pw_hash"] = _check_pw(body.password)
    db.update("doc_spaces", sid, **vals)
    log(user, "docs_space_edit", body.name)
    return {"ok": True}


@router.delete("/spaces/{sid}")
def del_space(sid: int, request: Request, user: dict = Depends(require("admin"))):
    s = _space(sid)
    _require_access(request, user, s)
    db.run("DELETE FROM doc_spaces WHERE id=?", (sid,))
    log(user, "docs_space_delete", s["name"])
    return {"ok": True}


class UnlockIn(BaseModel):
    password: str = Field(max_length=200)


def _unlock(kind: str, row: dict, body: UnlockIn, user: dict):
    key = f"doc:{user['username']}:{kind}{row['id']}"
    security.throttle_check(key)
    if not row["pw_hash"]:
        return {"token": "", "expires": 0}
    if not security.verify_password(body.password, row["pw_hash"]):
        security.throttle_fail(key)
        db.audit(user["username"], "docs_unlock_failed", f"{kind}:{row['id']}", "", user.get("ip", ""))
        raise HTTPException(403, "Incorrect password")
    security.throttle_clear(key)
    tok, exp = _make_unlock(user, kind, row["id"])
    return {"token": tok, "expires": exp}


@router.post("/spaces/{sid}/unlock")
def unlock_space(sid: int, body: UnlockIn, user: dict = Depends(current_user)):
    return _unlock("space", _space(sid), body, user)


@router.post("/pages/{pid}/unlock")
def unlock_page(pid: int, body: UnlockIn, user: dict = Depends(current_user)):
    return _unlock("page", _page(pid), body, user)


# --------------------------------------------------------------------------- pages
def _meta(p: dict) -> dict:
    return {"id": p["id"], "space_id": p["space_id"], "parent_id": p["parent_id"], "title": p["title"], "position": p["position"],
            "tags": p["tags"], "editor": p["editor"], "protected": bool(p["pw_hash"]), "author": p["author"],
            "updated": p["updated"], "version": p["version"]}


@router.get("/spaces/{sid}/pages")
def pages(sid: int, request: Request, user: dict = Depends(current_user)):
    s = _space(sid)
    _require_access(request, user, s)
    return [_meta(p) for p in db.q("SELECT * FROM doc_pages WHERE space_id=? ORDER BY COALESCE(parent_id,0), position, title COLLATE NOCASE", (sid,))]


@router.get("/pages/{pid}")
def get_page(pid: int, request: Request, user: dict = Depends(current_user)):
    p = _page(pid)
    _require_access(request, user, _space(p["space_id"]), p)
    out = _meta(p)
    out["body"] = p["body"]
    out["blocks"] = json.loads(p["blocks"]) if p["blocks"] else None
    out["created"] = p["created"]
    return out


class PageIn(BaseModel):
    space_id: Optional[int] = None
    parent_id: Optional[int] = None
    title: str = Field(min_length=1, max_length=200)
    body: str = Field("", max_length=500_000)
    blocks: Optional[list] = None
    editor: Literal["markdown", "blocks", "diagram"] = "markdown"
    tags: str = Field("", max_length=200)
    position: Optional[int] = None
    base_version: Optional[int] = None
    password: Optional[str] = Field(None, max_length=200)
    remove_password: bool = False


def _snapshot(p: dict, user: dict) -> None:
    db.insert("doc_versions", page_id=p["id"], title=p["title"], body=p["body"], blocks=p["blocks"], editor=p["editor"],
              author=user["username"], created=now())
    keep = int(settings()["versions_kept"])
    db.run("DELETE FROM doc_versions WHERE page_id=? AND id NOT IN (SELECT id FROM doc_versions WHERE page_id=? ORDER BY id DESC LIMIT ?)",
           (p["id"], p["id"], keep))


def _check_parent(space_id: int, parent_id: int | None, self_id: int | None = None) -> None:
    if parent_id is None:
        return
    par = db.one("SELECT * FROM doc_pages WHERE id=?", (parent_id,))
    if not par or par["space_id"] != space_id:
        raise HTTPException(400, "Parent page is not in this space")
    cur = par  # forbid cycles
    while cur:
        if self_id is not None and cur["id"] == self_id:
            raise HTTPException(400, "A page cannot be moved inside itself")
        cur = db.one("SELECT * FROM doc_pages WHERE id=?", (cur["parent_id"],)) if cur["parent_id"] else None


@router.post("/pages")
def add_page(body: PageIn, request: Request, user: dict = Depends(require("technician"))):
    if not body.space_id:
        raise HTTPException(400, "space_id required")
    s = _space(body.space_id)
    _require_access(request, user, s)
    _check_parent(s["id"], body.parent_id)
    if body.editor not in settings()["editors"]:
        raise HTTPException(400, "That editor type is turned off in the documentation settings")
    pos = body.position if body.position is not None else (db.one("SELECT COALESCE(MAX(position),0)+1 n FROM doc_pages WHERE space_id=? AND parent_id IS ?", (s["id"], body.parent_id))["n"])
    pid = db.insert("doc_pages", space_id=s["id"], parent_id=body.parent_id, title=body.title, body=body.body,
                    blocks=json.dumps(body.blocks) if body.blocks is not None else None, editor=body.editor, tags=body.tags, position=pos,
                    pw_hash=_check_pw(body.password) if body.password else None, author=user["username"], created=now(), updated=now())
    db.update("doc_spaces", s["id"], updated=now())
    log(user, "docs_page_create", body.title)
    hooks.emit("docs.saved", {"page_id": pid, "title": body.title, "space_id": s["id"], "new": True})
    return {"id": pid}


@router.put("/pages/{pid}")
def edit_page(pid: int, body: PageIn, request: Request, user: dict = Depends(require("technician"))):
    p = _page(pid)
    s = _space(p["space_id"])
    _require_access(request, user, s, p)
    if body.base_version is not None and body.base_version != p["version"]:
        raise HTTPException(409, "Someone else saved a newer version of this page. Copy your changes, reload, and merge.")
    _check_parent(s["id"], body.parent_id, pid)
    if body.editor not in settings()["editors"] and body.editor != p["editor"]:
        raise HTTPException(400, "That editor type is turned off in the documentation settings")
    _snapshot(p, user)
    vals = dict(title=body.title, body=body.body, blocks=json.dumps(body.blocks) if body.blocks is not None else None, editor=body.editor,
                tags=body.tags, parent_id=body.parent_id, updated=now(), version=p["version"] + 1, author=user["username"])
    if body.position is not None:
        vals["position"] = body.position
    if body.remove_password:
        vals["pw_hash"] = None
    elif body.password:
        vals["pw_hash"] = _check_pw(body.password)
    db.update("doc_pages", pid, **vals)
    db.update("doc_spaces", s["id"], updated=now())
    hooks.emit("docs.saved", {"page_id": pid, "title": body.title, "space_id": s["id"], "new": False})
    return {"ok": True, "version": p["version"] + 1}


@router.delete("/pages/{pid}")
def del_page(pid: int, request: Request, user: dict = Depends(require("technician"))):
    p = _page(pid)
    _require_access(request, user, _space(p["space_id"]), p)
    db.run("UPDATE doc_pages SET parent_id=? WHERE parent_id=?", (p["parent_id"], pid))  # children move up one level
    db.run("DELETE FROM doc_pages WHERE id=?", (pid,))
    log(user, "docs_page_delete", p["title"])
    return {"ok": True}


@router.get("/pages/{pid}/versions")
def versions(pid: int, request: Request, user: dict = Depends(current_user)):
    p = _page(pid)
    _require_access(request, user, _space(p["space_id"]), p)
    return db.q("SELECT id,title,author,created,length(body) size FROM doc_versions WHERE page_id=? ORDER BY id DESC", (pid,))


@router.get("/pages/{pid}/versions/{vid}")
def version(pid: int, vid: int, request: Request, user: dict = Depends(current_user)):
    p = _page(pid)
    _require_access(request, user, _space(p["space_id"]), p)
    v = db.one("SELECT * FROM doc_versions WHERE id=? AND page_id=?", (vid, pid))
    if not v:
        raise HTTPException(404, "Version not found")
    v["blocks"] = json.loads(v["blocks"]) if v["blocks"] else None
    return v


@router.post("/pages/{pid}/restore/{vid}")
def restore(pid: int, vid: int, request: Request, user: dict = Depends(require("technician"))):
    p = _page(pid)
    _require_access(request, user, _space(p["space_id"]), p)
    v = db.one("SELECT * FROM doc_versions WHERE id=? AND page_id=?", (vid, pid))
    if not v:
        raise HTTPException(404, "Version not found")
    _snapshot(p, user)
    db.update("doc_pages", pid, title=v["title"], body=v["body"], blocks=v["blocks"], editor=v["editor"], updated=now(),
              version=p["version"] + 1, author=user["username"])
    log(user, "docs_page_restore", p["title"], str(vid))
    return {"ok": True}


@router.get("/search")
def search(q: str, request: Request, user: dict = Depends(current_user)):
    q = q.strip()
    if len(q) < 2:
        return []
    like = f"%{q}%"
    out = []
    for p in db.q("""SELECT p.*, s.name space_name, s.pw_hash s_pw FROM doc_pages p JOIN doc_spaces s ON s.id=p.space_id
                     WHERE p.title LIKE ? OR p.body LIKE ? OR p.tags LIKE ? ORDER BY p.updated DESC LIMIT 100""", (like, like, like)):
        if p["s_pw"] and not _unlocked(request, user, "space", p["space_id"]):
            continue
        if p["pw_hash"] and not _unlocked(request, user, "page", p["id"]):
            continue
        i = p["body"].lower().find(q.lower())
        snippet = p["body"][max(0, i - 40): i + 100].replace("\n", " ") if i >= 0 else ""
        out.append({**_meta(p), "space_name": p["space_name"], "snippet": snippet})
    return out[:40]
