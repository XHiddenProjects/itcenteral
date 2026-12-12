"""Documentation builder: spaces, nested pages, version history, optional password protection."""
import json
import time
from typing import Literal, Optional

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from . import roles, db, hooks, security
from .deps import log, now
from .security import current_user, require

router = APIRouter(prefix="/api/docs", tags=["docs"])

EDITORS = ("markdown", "html", "bbcode")
DEFAULT_SETTINGS = {
    "default_editor": "markdown", "editors": list(EDITORS), "allow_protection": True, "unlock_minutes": 30,
    "min_password_length": 8, "mermaid_theme": "default", "allow_export": True, "protect_new_spaces": False,
    "versions_kept": 30, "autosave": True, "allow_publishing": True,
}


def settings() -> dict:
    s = dict(DEFAULT_SETTINGS)
    s.update(db.get_setting("docs_settings", {}) or {})
    stored = list(s.get("editors", []))
    legacy = any(e not in EDITORS for e in stored)  # older installs listed blocks / diagram: they only ever had Markdown to carry over, so offer all three
    s["editors"] = list(EDITORS) if legacy else ([e for e in stored if e in EDITORS] or list(EDITORS))
    if s.get("default_editor") not in s["editors"]:
        s["default_editor"] = s["editors"][0]
    return s


def _blocks_to_markdown(blocks: list) -> str:
    out = []
    for b in blocks or []:
        t, ls = str(b.get("text", "")), str(b.get("text", "")).split("\n")
        ty = b.get("type")
        if ty in ("h1", "h2", "h3"):
            out.append("#" * int(ty[1]) + " " + t)
        elif ty == "bullets":
            out.append("\n".join("- " + x for x in ls))
        elif ty == "numbers":
            out.append("\n".join(f"{i + 1}. {x}" for i, x in enumerate(ls)))
        elif ty == "todo":
            out.append("\n".join(("- [x] " + x[4:]) if x.lower().startswith("[x] ") else "- [ ] " + (x[4:] if x.startswith("[ ] ") else x) for x in ls))
        elif ty == "quote":
            out.append("\n".join("> " + x for x in ls))
        elif ty == "callout":
            out.append("> [!NOTE]\n" + "\n".join("> " + x for x in ls))
        elif ty == "code":
            lang = b.get("lang", "")
            out.append("```" + (lang if lang.replace("+", "").replace("#", "").replace("-", "").isalnum() and len(lang) < 21 else "") + "\n" + t + "\n```")
        elif ty == "diagram":
            out.append("```mermaid\n" + t + "\n```")
        elif ty == "divider":
            out.append("---")
        else:
            out.append(t)
    return "\n\n".join(out)


def migrate_editors() -> None:
    """The block and diagram editors were replaced by HTML and BBCode. Existing pages keep their content as Markdown."""
    for table in ("doc_pages", "doc_versions"):
        for r in db.q(f"SELECT id, body, blocks, editor FROM {table} WHERE editor IN ('blocks','diagram')"):
            if r["editor"] == "diagram":
                body = "```mermaid\n" + (r["body"] or "") + "\n```"
            else:
                try:
                    body = _blocks_to_markdown(json.loads(r["blocks"])) if r["blocks"] else (r["body"] or "")
                except (ValueError, AttributeError, TypeError):
                    body = r["body"] or ""
            db.update(table, r["id"], body=body, blocks=None, editor="markdown")
    db.run("UPDATE doc_spaces SET editor='markdown' WHERE editor IN ('blocks','diagram')")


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


# --------------------------------------------------------------------------- who may see a space or page
# `access` is {"roles": [...], "users": [...]}. Empty means everyone who can use documentation. Administrators always have access (so nobody
# can lock the team out), a page's author keeps access to it, and a restriction on a page also covers the pages below it.
def _acl(raw) -> dict:
    try:
        a = json.loads(raw) if isinstance(raw, str) and raw else (raw or {})
    except ValueError:
        a = {}
    return {"roles": [str(x) for x in (a.get("roles") or [])], "users": [str(x) for x in (a.get("users") or [])]}


def _restricted(raw) -> bool:
    a = _acl(raw)
    return bool(a["roles"] or a["users"])


def _in_acl(user: dict, raw, author: str | None = None) -> bool:
    a = _acl(raw)
    if not (a["roles"] or a["users"]):
        return True
    return (roles.effective_level(user["role"]) >= 3 and user["role"] in roles.BUILTIN) or user["role"] in a["roles"] or user["username"] in a["users"] or (bool(author) and author == user["username"])


def can_see(user: dict, space: dict, page: dict | None = None, by_id: dict | None = None) -> bool:
    if not _in_acl(user, space.get("access")):
        return False
    depth = 0
    while page and depth < 50:
        if not _in_acl(user, page.get("access"), page.get("author")):
            return False
        pid = page.get("parent_id")
        page = (by_id or {}).get(pid) if by_id is not None else (db.one("SELECT * FROM doc_pages WHERE id=?", (pid,)) if pid else None)
        depth += 1
    return True


class AccessIn(BaseModel):
    roles: list[str] = Field(default_factory=list, max_length=50)
    users: list[str] = Field(default_factory=list, max_length=200)


def _check_access_in(a: AccessIn) -> str | None:
    for r in a.roles:
        if not roles.is_valid_role(r):
            raise HTTPException(400, f"Unknown role: {r}")
    for u in a.users:
        if not db.one("SELECT 1 FROM users WHERE username=?", (u,)):
            raise HTTPException(400, f"Unknown user: {u}")
    if not a.roles and not a.users:
        return None
    return json.dumps({"roles": sorted(set(a.roles)), "users": sorted(set(a.users))})


def _require_access(request: Request, user: dict, space: dict, page: dict | None = None) -> None:
    if not can_see(user, space, page):
        raise HTTPException(403, "You do not have access to this " + ("page" if page else "space"))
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
            "protected": bool(s["pw_hash"]), "restricted": _restricted(s.get("access")), "access": _acl(s.get("access")), "pages": n, "updated": s["updated"],
            "published": bool(s.get("published")), "slug": s.get("slug"), "published_at": s.get("published_at"), "pub_index": bool(s.get("pub_index"))}


# --------------------------------------------------------------------------- settings
@router.get("/settings")
def get_settings(user: dict = Depends(current_user)):
    return settings()


class DocSettings(BaseModel):
    default_editor: Literal["markdown", "html", "bbcode"] = "markdown"
    editors: list[Literal["markdown", "html", "bbcode"]] = Field(min_length=1)
    allow_protection: bool = True
    unlock_minutes: int = Field(30, ge=1, le=1440)
    min_password_length: int = Field(8, ge=4, le=128)
    mermaid_theme: Literal["default", "dark", "forest", "neutral"] = "default"
    allow_export: bool = True
    protect_new_spaces: bool = False
    versions_kept: int = Field(30, ge=1, le=200)
    autosave: bool = True
    allow_publishing: bool = True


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
    editor: Literal["markdown", "html", "bbcode"] = "markdown"
    password: Optional[str] = Field(None, max_length=200)
    remove_password: bool = False
    access: Optional["AccessIn"] = None


@router.get("/access-options")
def access_options(user: dict = Depends(require("technician"))):
    """The roles and people a restriction can name."""
    return {"roles": [r for r in roles.BUILTIN] + [r["name"] for r in db.q("SELECT name FROM roles ORDER BY name COLLATE NOCASE")],
            "users": [u["username"] for u in db.q("SELECT username FROM users WHERE disabled=0 ORDER BY username COLLATE NOCASE")]}


@router.get("/spaces")
def spaces(user: dict = Depends(current_user)):
    return [_pub_space(s) for s in db.q("SELECT * FROM doc_spaces ORDER BY name COLLATE NOCASE") if can_see(user, s)]


@router.post("/spaces")
def add_space(body: SpaceIn, user: dict = Depends(require("technician"))):
    if settings()["protect_new_spaces"] and not body.password:
        raise HTTPException(400, "New spaces must be password protected (documentation settings)")
    sid = db.insert("doc_spaces", name=body.name, description=body.description, icon=body.icon, editor=body.editor,
                    pw_hash=_check_pw(body.password) if body.password else None, created=now(), updated=now(),
                    access=_check_access_in(body.access) if body.access else None)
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
        if s.get("published"):  # a password and a public address contradict each other: the password wins
            vals["published"] = 0
            hooks.emit("docs.unpublished", {"space_id": sid, "name": s["name"], "reason": "password set"})
    if body.access is not None:
        vals["access"] = _check_access_in(body.access)
        if vals["access"] and s.get("published"):  # a restricted space cannot also be public
            vals["published"] = 0
            hooks.emit("docs.unpublished", {"space_id": sid, "name": s["name"], "reason": "access restricted"})
    db.update("doc_spaces", sid, **vals)
    log(user, "docs_space_edit", body.name, "access changed" if body.access is not None else "")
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
            "tags": p["tags"], "editor": p["editor"], "protected": bool(p["pw_hash"]), "restricted": _restricted(p.get("access")), "access": _acl(p.get("access")), "author": p["author"],
            "updated": p["updated"], "version": p["version"], "hide_public": bool(p.get("hide_public"))}


@router.get("/spaces/{sid}/pages")
def pages(sid: int, request: Request, user: dict = Depends(current_user)):
    s = _space(sid)
    _require_access(request, user, s)
    rows = db.q("SELECT * FROM doc_pages WHERE space_id=? ORDER BY COALESCE(parent_id,0), position, title COLLATE NOCASE", (sid,))
    by_id = {r["id"]: r for r in rows}
    return [_meta(p) for p in rows if can_see(user, s, p, by_id)]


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
    hide_public: Optional[bool] = None
    access: Optional[AccessIn] = None
    space_id: Optional[int] = None
    parent_id: Optional[int] = None
    title: str = Field(min_length=1, max_length=200)
    body: str = Field("", max_length=500_000)
    blocks: Optional[list] = None
    editor: Literal["markdown", "html", "bbcode"] = "markdown"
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
                    pw_hash=_check_pw(body.password) if body.password else None, author=user["username"], created=now(), updated=now(),
                    hide_public=int(bool(body.hide_public)), access=_check_access_in(body.access) if body.access else None)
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
    if body.hide_public is not None:
        vals["hide_public"] = int(body.hide_public)
    if body.access is not None:
        vals["access"] = _check_access_in(body.access)
        log(user, "docs_page_access", p["title"], "restricted" if vals["access"] else "opened to everyone")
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
    for p in db.q("""SELECT p.*, s.name space_name, s.pw_hash s_pw, s.access s_access FROM doc_pages p JOIN doc_spaces s ON s.id=p.space_id
                     WHERE p.title LIKE ? OR p.body LIKE ? OR p.tags LIKE ? ORDER BY p.updated DESC LIMIT 100""", (like, like, like)):
        if not can_see(user, {"access": p["s_access"]}, p):
            continue
        if p["s_pw"] and not _unlocked(request, user, "space", p["space_id"]):
            continue
        if p["pw_hash"] and not _unlocked(request, user, "page", p["id"]):
            continue
        i = p["body"].lower().find(q.lower())
        snippet = p["body"][max(0, i - 40): i + 100].replace("\n", " ") if i >= 0 else ""
        out.append({**_meta(p), "space_name": p["space_name"], "snippet": snippet})
    return out[:40]


# --------------------------------------------------------------------------- publishing
# A published space is readable by anyone who can reach the server, without signing in, at /docs/<slug>.
# Password-protected spaces and pages, and pages marked "hide from published site", are never part of it.
import re as _re

RESERVED_SLUGS = {"api", "new", "settings", "search", "assets", "static", "admin", "login", "portal", "docs", "index"}
_SLUG = _re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,58}[a-z0-9])$")


def slugify(name: str) -> str:
    s = _re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:60].strip("-")
    return s


def valid_slug(slug: str) -> str:
    if not _SLUG.match(slug or "") or "--" in slug:
        raise HTTPException(400, "The address can use lowercase letters, numbers and single hyphens (2-60 characters)")
    if not _re.search(r"[a-z]", slug):
        raise HTTPException(400, "The address must contain at least one letter")  # purely numeric addresses belong to the editor's own links
    if slug in RESERVED_SLUGS:
        raise HTTPException(400, f"“{slug}” is reserved; choose another address")
    return slug


class PublishIn(BaseModel):
    slug: Optional[str] = Field(None, max_length=60)
    indexing: bool = False  # let search engines list it


@router.post("/spaces/{sid}/publish")
def publish_space(sid: int, body: PublishIn, request: Request, user: dict = Depends(require("technician"))):
    if not settings()["allow_publishing"]:
        raise HTTPException(403, "Publishing is turned off in the documentation settings")
    s = _space(sid)
    _require_access(request, user, s)
    if _restricted(s.get("access")):
        raise HTTPException(400, "A space with restricted access cannot be published (a public space is readable by everyone). Remove the restriction first.")
    if s["pw_hash"]:
        raise HTTPException(400, "A password-protected space cannot be published. Remove its password first (a public space is readable by everyone).")
    slug = valid_slug(body.slug or s.get("slug") or slugify(s["name"]))
    clash = db.one("SELECT id FROM doc_spaces WHERE slug=? AND id<>?", (slug, sid))
    if clash:
        raise HTTPException(409, f"The address /docs/{slug} is already used by another space")
    db.update("doc_spaces", sid, slug=slug, published=1, pub_index=int(body.indexing), published_at=now())
    log(user, "docs_publish", s["name"], f"/docs/{slug}")
    hooks.emit("docs.published", {"space_id": sid, "name": s["name"], "slug": slug, "path": f"/docs/{slug}"})
    return {"slug": slug, "path": f"/docs/{slug}", "published": True}


@router.delete("/spaces/{sid}/publish")
def unpublish_space(sid: int, request: Request, user: dict = Depends(require("technician"))):
    s = _space(sid)
    _require_access(request, user, s)
    db.update("doc_spaces", sid, published=0)  # the slug stays reserved for this space, so the address is not handed to someone else
    log(user, "docs_unpublish", s["name"])
    hooks.emit("docs.unpublished", {"space_id": sid, "name": s["name"], "reason": "unpublished"})
    return {"published": False}


def published_space(slug: str) -> dict | None:
    s = db.one("SELECT * FROM doc_spaces WHERE slug=? AND published=1 AND pw_hash IS NULL", (slug,))
    return None if s and _restricted(s.get("access")) else s


def public_pages(space_id: int) -> list[dict]:
    """Pages visible on the public site: not protected, not hidden, and no protected/hidden ancestor."""
    rows = db.q("SELECT * FROM doc_pages WHERE space_id=? ORDER BY COALESCE(parent_id,0), position, title COLLATE NOCASE", (space_id,))
    by_id = {r["id"]: r for r in rows}

    def ok(r: dict, depth: int = 0) -> bool:
        if r["pw_hash"] or r.get("hide_public") or _restricted(r.get("access")):
            return False
        pid = r["parent_id"]
        return pid is None or (depth < 50 and pid in by_id and ok(by_id[pid], depth + 1))
    return [r for r in rows if ok(r)]


pub_router = APIRouter(prefix="/api/public/docs", tags=["public docs"])
_hits: dict[str, list[float]] = {}


def _rate(request: Request) -> None:
    """Anonymous endpoints: at most 240 requests a minute per address."""
    ip = request.client.host if request.client else "?"
    t = time.time()
    q = [x for x in _hits.get(ip, []) if x > t - 60]
    if len(q) >= 240:
        raise HTTPException(429, "Too many requests, try again in a minute")
    q.append(t)
    _hits[ip] = q
    if len(_hits) > 5000:
        for k in [k for k, v in _hits.items() if not v or v[-1] < t - 60]:
            _hits.pop(k, None)


def _public_space_or_404(slug: str) -> dict:
    s = published_space(slug)
    if not s:
        raise HTTPException(404, "Not found")
    return s


@pub_router.get("/{slug}")
def public_space(slug: str, request: Request):
    _rate(request)
    s = _public_space_or_404(slug)
    return {"name": s["name"], "description": s["description"], "slug": slug, "updated": s["updated"], "indexing": bool(s.get("pub_index")),
            "pages": [{"id": p["id"], "parent_id": p["parent_id"], "title": p["title"], "position": p["position"], "updated": p["updated"]} for p in public_pages(s["id"])]}


@pub_router.get("/{slug}/pages/{pid}")
def public_page(slug: str, pid: int, request: Request):
    _rate(request)
    s = _public_space_or_404(slug)
    p = next((x for x in public_pages(s["id"]) if x["id"] == pid), None)
    if not p:
        raise HTTPException(404, "Not found")
    body = p["body"] or ""
    return {"id": p["id"], "title": p["title"], "body": body, "editor": p["editor"] if p["editor"] in EDITORS else "markdown", "tags": p["tags"], "updated": p["updated"], "author": p["author"]}


@pub_router.get("/{slug}/search")
def public_search(slug: str, q: str, request: Request):
    _rate(request)
    s = _public_space_or_404(slug)
    q = q.strip()[:100].lower()
    if len(q) < 2:
        return []
    out = []
    for p in public_pages(s["id"]):
        hay = ((p["title"] or "") + "\n" + (p["body"] or "")).lower()
        i = hay.find(q)
        if i < 0:
            continue
        body = p["body"] or ""
        j = max(0, body.lower().find(q) - 60)
        out.append({"id": p["id"], "title": p["title"], "snippet": body[j:j + 160].replace("\n", " ")})
        if len(out) >= 30:
            break
    return out
