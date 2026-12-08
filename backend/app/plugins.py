"""Plugins (add-ons): themes, UI extensions, event hooks and optional server-side Python hooks.

Layout: <plugins dir>/<id>/plugin.json with optional files. Two directories are scanned: the built-in
examples shipped with ITCenteral and the data directory's `plugins/` folder.

Security model
* The web UI can install only *static* plugins (themes, JS/CSS UI extensions, manifests). Python files are
  rejected, so nothing uploaded through the browser can execute on the server.
* Server-side Python (`plugin.py`) runs only if an administrator enables "Allow server-side plugins" AND
  enables that plugin, and the file was placed on disk by whoever administers the host.
* Frontend plugin scripts run in the browser with the signed-in user's session. Only install plugins you trust.
"""
import os
import base64
import importlib.util
import io
import json
import logging
import re
import zipfile
from pathlib import Path

from . import db, hooks
from .config import BUILTIN_PLUGIN_DIR, PLUGIN_DIR
from .errors import UserError

logger = logging.getLogger("itcenteral.plugins")

ID_RE = re.compile(r"^[a-z0-9][a-z0-9_\-]{1,40}$")
STATIC_EXT = {".js", ".css", ".json", ".svg", ".png", ".jpg", ".webp", ".woff2", ".md", ".txt"}
MAX_ZIP = 2 * 1024 * 1024
class Text(str):
    """Return this from a plugin route handler to send plain text (for example an install script) instead of JSON."""


_loaded: dict[str, object] = {}
_routes: dict[str, list] = {}   # plugin id -> [(method, compiled path regex, auth, handler)]
ROLES = ("viewer", "technician", "admin", "public")


def _dirs() -> list[tuple[str, Path]]:
    out = [("user", PLUGIN_DIR)]
    if BUILTIN_PLUGIN_DIR.exists():
        out.append(("builtin", BUILTIN_PLUGIN_DIR))
    return out


def _read_manifest(d: Path) -> dict | None:
    try:
        m = json.loads((d / "plugin.json").read_text("utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(m, dict) or not ID_RE.match(str(m.get("id", ""))) or m["id"] != d.name:
        return None
    return m


def discover() -> dict[str, dict]:
    found: dict[str, dict] = {}
    for origin, base in _dirs():
        if not base.exists():
            continue
        for d in sorted(p for p in base.iterdir() if p.is_dir()):
            m = _read_manifest(d)
            if m and m["id"] not in found:
                found[m["id"]] = {"manifest": m, "dir": d, "origin": origin, "has_python": (d / "plugin.py").exists()}
    return found


RENAMED: dict[str, str] = {}   # plugin ids that changed (old id -> new id)


def enabled_ids() -> set[str]:
    return {RENAMED.get(i, i) for i in (db.get_setting("plugins_enabled", []) or [])}


def python_allowed() -> bool:
    return bool(db.get_setting("plugins_allow_python", False))


LANG_RE = re.compile(r"^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})?$")
MAX_LANG_STRINGS, MAX_LANG_TEXT = 2000, 2000


def lang_packs(code: str | None = None) -> dict[str, dict]:
    """Translations shipped by ENABLED plugins and themes: <plugin>/lang/<code>.json = {"name": "Français", "rtl": false, "strings": {English: translation}}.
    Returns {code: {"name", "rtl", "strings"}} (or just one code). Plain text only, size-limited; the host merges them under the core strings."""
    out: dict[str, dict] = {}
    for pid, p in discover().items():
        if pid not in enabled_ids():
            continue
        d = p["dir"] / "lang" if "dir" in p else None
        if not d or not d.is_dir():
            continue
        for f in sorted(d.glob("*.json")):
            if not LANG_RE.match(f.stem) or (code and f.stem != code) or f.stat().st_size > 512 * 1024:
                continue
            try:
                data = json.loads(f.read_text("utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(data, dict):
                continue
            slot = out.setdefault(f.stem, {"name": "", "rtl": False, "strings": {}})
            if isinstance(data.get("name"), str) and not slot["name"]:
                slot["name"] = data["name"][:60]
            slot["rtl"] = slot["rtl"] or bool(data.get("rtl"))
            for k, v in list((data.get("strings") or {}).items())[:MAX_LANG_STRINGS]:
                if isinstance(k, str) and isinstance(v, str) and 0 < len(k) <= MAX_LANG_TEXT and len(v) <= MAX_LANG_TEXT:
                    slot["strings"].setdefault(k, v)
    return out


def public_info(pid: str, p: dict) -> dict:
    m = p["manifest"]
    return {
        "id": pid, "name": str(m.get("name", pid))[:80], "version": str(m.get("version", ""))[:20],
        "description": str(m.get("description", ""))[:400], "author": str(m.get("author", ""))[:80],
        "origin": p["origin"], "enabled": pid in enabled_ids(), "has_python": p["has_python"], "trusted_builtin": _trusted_builtin(p),
        "python_active": pid in _loaded,
        "hooks": [h for h in (m.get("hooks") or []) if isinstance(h, str)][:30],
        "themes": [{"id": t.get("id"), "name": t.get("name"), "dark": bool(t.get("dark")), "family": t.get("family")} for t in (m.get("themes") or []) if isinstance(t, dict)],
        "ui": bool(m.get("ui")),
        "languages": sorted(f.stem for f in (p["dir"] / "lang").glob("*.json") if LANG_RE.match(f.stem)) if "dir" in p and (p["dir"] / "lang").is_dir() else [],
    }


def listing() -> list[dict]:
    return [public_info(pid, p) for pid, p in discover().items()]


def active_ui() -> list[dict]:
    """What the browser loads for enabled plugins."""
    out = []
    on = enabled_ids()
    for pid, p in discover().items():
        if pid not in on:
            continue
        m, ui = p["manifest"], p["manifest"].get("ui") or {}
        base = f"/plugin-assets/{pid}/"

        def safe(files):
            return [base + f for f in (files or []) if isinstance(f, str) and _safe_rel(f)]
        out.append({"id": pid, "name": m.get("name", pid), "version": m.get("version", ""),
                    "scripts": safe(ui.get("scripts") or ([ui["script"]] if ui.get("script") else [])),
                    "styles": safe(ui.get("styles") or ([ui["style"]] if ui.get("style") else [])),
                    "themes": [{"id": t["id"], "name": t.get("name", t["id"]), "dark": bool(t.get("dark")), "css": base + t["css"],
                                "family": t["family"] if re.match(r"^[a-z0-9]{2,20}$", str(t.get("family", ""))) else None,
                                "mode": t.get("mode") if t.get("mode") in ("light", "dark") else None}
                               for t in (m.get("themes") or []) if isinstance(t, dict) and re.match(r"^[a-z0-9\-]{2,30}$", str(t.get("id", "")))
                               and isinstance(t.get("css"), str) and _safe_rel(t["css"])]})
    return out


def _safe_rel(rel: str) -> bool:
    pp = Path(rel)
    return bool(rel) and not pp.is_absolute() and ".." not in pp.parts and pp.suffix.lower() in STATIC_EXT


def asset_path(pid: str, rel: str) -> Path | None:
    p = discover().get(pid)
    if not p or pid not in enabled_ids():
        return None
    html_ok = p["origin"] == "builtin" and Path(rel).suffix == ".html" and ".." not in Path(rel).parts and not Path(rel).is_absolute()
    if not (_safe_rel(rel) or html_ok):
        return None
    base = os.path.realpath(str(p["dir"]))
    full = os.path.realpath(os.path.join(base, os.path.normpath(rel)))
    if not full.startswith(base + os.sep):
        return None
    return Path(full) if os.path.isfile(full) else None


# --------------------------------------------------------------------------- server-side hooks
class PluginAPI:
    """The small surface handed to server-side plugins."""

    def __init__(self, pid: str):
        self.id = pid
        self.logger = logging.getLogger(f"itcenteral.plugin.{pid}")

    def on(self, event: str, fn) -> None:
        if event != "*" and event not in hooks.EVENTS:
            raise ValueError(f"Unknown event {event}")
        hooks.subscribe("plugin:" + self.id, event, fn)

    def emit(self, event: str, data: dict | None = None) -> None:
        hooks.emit(f"plugin.{self.id}.{event}", data or {})

    def route(self, method: str, path: str, handler, auth: str = "technician") -> None:
        """Expose `handler(ctx)` at /api/x/<id>/<path> (signed-in users with at least role `auth`) or, with auth="public",
        at /api/pub/<id>/<path> where the handler must authenticate the caller itself (for example a device token).
        `path` may contain {name} placeholders. The handler returns something JSON-serialisable and may raise UserError."""
        if auth not in ROLES or method.upper() not in ("GET", "POST", "PUT", "DELETE"):
            raise ValueError("bad route definition")
        rx = re.compile("^" + re.sub(r"\\\{(\w+)\\\}", r"(?P<\1>[^/]+)", re.escape(path.strip("/"))) + "$")
        _routes.setdefault(self.id, []).append((method.upper(), rx, auth, handler))

    def get(self, key: str, default=None):
        return db.get_setting(f"plugin:{self.id}:{key}", default)

    def set(self, key: str, value) -> None:
        db.set_setting(f"plugin:{self.id}:{key}", value)


def _trusted_builtin(p: dict) -> bool:
    """First-party plugins shipped inside the application may declare "trusted_builtin": they run without the global
    Python-plugins switch, because they are part of the release (still off until an administrator enables them)."""
    return p["origin"] == "builtin" and bool(p["manifest"].get("trusted_builtin"))


def reload_python() -> None:
    """(Re)register server-side hooks for enabled plugins. Called at start-up and when settings change."""
    for pid, mod in list(_loaded.items()):
        hooks.unsubscribe_all("plugin:" + pid)
        try:
            if hasattr(mod, "unload"):
                mod.unload()
        except Exception:  # noqa: BLE001
            logger.exception("plugin %s failed to unload", pid)
    _loaded.clear()
    _routes.clear()
    on = enabled_ids()
    for pid, p in discover().items():
        if pid not in on or not p["has_python"]:
            continue
        if not (python_allowed() or _trusted_builtin(p)):
            continue
        try:
            spec = importlib.util.spec_from_file_location(f"itcenteral_plugin_{pid.replace('-', '_')}", p["dir"] / "plugin.py")
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            if hasattr(mod, "register"):
                mod.register(PluginAPI(pid))
            _loaded[pid] = mod
            logger.info("plugin %s loaded", pid)
        except Exception:  # noqa: BLE001 - a broken plugin must not stop the server
            logger.exception("plugin %s failed to load", pid)


def find_route(pid: str, method: str, path: str, public: bool):
    """Match a request to a route registered by an enabled, loaded plugin. Returns (handler, auth, params) or None."""
    if pid not in _loaded:
        return None
    for m, rx, auth, handler in _routes.get(pid, ()):
        if m == method and (auth == "public") == public:
            hit = rx.match(path.strip("/"))
            if hit:
                return handler, auth, hit.groupdict()
    return None


def set_enabled(pid: str, on: bool) -> None:
    if pid not in discover():
        raise UserError("Plugin not found")
    cur = enabled_ids()
    cur.add(pid) if on else cur.discard(pid)
    db.set_setting("plugins_enabled", sorted(cur))
    reload_python()
    hooks.emit("plugin.changed", {"id": pid, "enabled": on})


def install_zip(b64: str) -> str:
    """Install a static plugin from a base64 zip. Rejects anything that is not plain web assets."""
    try:
        raw = base64.b64decode(b64, validate=True)
    except ValueError:
        raise UserError("Upload is not valid base64")
    if len(raw) > MAX_ZIP:
        raise UserError("Plugin archive is larger than 2 MB")
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw))
    except zipfile.BadZipFile:
        raise UserError("Not a zip archive")
    names = [n for n in zf.namelist() if not n.endswith("/")]
    prefix = ""
    if "plugin.json" not in names:
        tops = {n.split("/")[0] for n in names}
        if len(tops) == 1 and f"{next(iter(tops))}/plugin.json" in names:
            prefix = next(iter(tops)) + "/"
        else:
            raise UserError("plugin.json not found at the top of the archive")
    try:
        manifest = json.loads(zf.read(prefix + "plugin.json"))
    except ValueError:
        raise UserError("plugin.json is not valid JSON")
    pid = str(manifest.get("id", ""))
    if not ID_RE.match(pid):
        raise UserError("Plugin id must be 2-41 characters: lowercase letters, digits, - or _")
    if pid in discover() and discover()[pid]["origin"] == "builtin":
        raise UserError("A built-in plugin already uses that id")
    dest = (PLUGIN_DIR / pid).resolve()
    total = 0
    files: list[tuple[str, bytes]] = []
    for n in names:
        rel = n[len(prefix):] if prefix and n.startswith(prefix) else n
        if rel != "plugin.json" and not _safe_rel(rel):
            raise UserError(f"File type not allowed in a web-installed plugin: {Path(rel).suffix or rel}. "
                            "Server-side (.py) plugins must be copied to the plugins folder on the server.")
        data = zf.read(n)
        total += len(data)
        if total > 6 * 1024 * 1024:
            raise UserError("Plugin is too large when extracted")
        files.append((rel, data))
    if manifest.get("backend") or any(r.endswith(".py") for r, _ in files):
        raise UserError("Server-side plugins cannot be installed from the browser")
    dest.mkdir(parents=True, exist_ok=True)
    base = os.path.realpath(str(dest))
    for rel, data in files:
        out = os.path.realpath(os.path.join(base, os.path.normpath(rel)))
        if not out.startswith(base + os.sep):  # zip-slip guard
            raise UserError("Archive contains an unsafe path")
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with open(out, "wb") as fh:
            fh.write(data)
    return pid
