"""Self-update from GitHub Releases.

Source/server installs: download `itcenteral-update-<version>.zip` (built by the release workflow), verify its SHA-256
against the release's SHA256SUMS.txt, back up the running code, swap it in, install changed dependencies, restart.
Packaged desktop installs: the Electron shell uses electron-updater against the same GitHub release; the backend
only reports availability and the right installer link.
"""
import hashlib
import logging
import os
import platform
import shutil
import subprocess
import sys
import threading
import time
import zipfile
from pathlib import Path

import requests
from packaging.version import InvalidVersion, Version

from . import db
from .errors import PublicError
from .config import BASE_DIR, DATA_DIR, FROZEN, GITHUB_REPO
from .version import __version__

BACKUPS = DATA_DIR / "backups"
STAGING = DATA_DIR / "updates"
REPO_RE = r"^[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+$"


logger = logging.getLogger("itcenteral.updater")


class UpdateError(PublicError):
    pass


def repo() -> str:
    """Fixed update source. Deployers can override it with ITCENTERAL_REPO; users cannot change it from the UI."""
    return GITHUB_REPO


def _headers() -> dict:
    h = {"Accept": "application/vnd.github+json", "User-Agent": f"ITCenteral/{__version__}"}
    tok = os.getenv("ITCENTERAL_UPDATE_TOKEN")  # private forks only; never stored or shown in the UI
    if tok:
        h["Authorization"] = "Bearer " + tok
    return h


def install_mode() -> str:
    if FROZEN:
        return "packaged"
    if (BASE_DIR / ".git").exists():
        return "git-checkout"
    return "source"


def _installer_for_platform(assets: list[dict]) -> dict | None:
    sysn = platform.system()
    pref = {"Windows": (".exe", ".msi"), "Darwin": (".dmg", ".zip"), "Linux": (".AppImage", ".deb", ".rpm")}.get(sysn, ())
    for ext in pref:
        for a in assets:
            if a["name"].endswith(ext) and "update" not in a["name"]:
                return a
    return None


def check() -> dict:
    r = repo()
    import re
    if not re.match(REPO_RE, r):
        return {"current": __version__, "configured": False, "available": False, "mode": install_mode(),
                "message": "The update source is not configured correctly. Contact your administrator."}
    try:
        resp = requests.get(f"https://api.github.com/repos/{r}/releases/latest", headers=_headers(), timeout=15)
    except requests.RequestException as e:
        logger.warning("GitHub release check failed: %r", e)
        raise UpdateError("Could not reach the update server (check this machine's internet access)")
    if resp.status_code == 404:
        raise UpdateError("No published release was found.")
    if resp.status_code in (403, 429):
        raise UpdateError("The update server is rate limiting requests; try again later.")
    if resp.status_code >= 400:
        logger.warning("GitHub release check returned HTTP %s", resp.status_code)
        raise UpdateError(f"The update server returned an error (HTTP {resp.status_code}); try again later.")
    try:
        rel = resp.json()
    except ValueError:
        raise UpdateError("The update server sent an unexpected response.")
    tag = rel["tag_name"].lstrip("vV")
    try:
        newer = Version(tag) > Version(__version__)
    except InvalidVersion:
        raise UpdateError(f"Release tag '{rel['tag_name']}' is not a valid version")
    assets = [{"name": a["name"], "size": a["size"], "url": a["browser_download_url"], "api_url": a["url"]} for a in rel.get("assets", [])]
    out = {"current": __version__, "latest": tag, "available": newer, "configured": True, "mode": install_mode(),
           "notes": (rel.get("body") or "")[:4000], "published": rel.get("published_at"), "page": None,
           "installer": _installer_for_platform(assets), "checked": time.time()}
    db.set_setting("update_status", {k: out[k] for k in ("latest", "available", "checked", "page")})
    return out


def _download(asset: dict, dest: Path) -> None:
    h = _headers()
    h["Accept"] = "application/octet-stream"
    with requests.get(asset["api_url"] if "Authorization" in h else asset["url"], headers=h, stream=True, timeout=60) as r:
        r.raise_for_status()
        with open(dest, "wb") as f:
            for chunk in r.iter_content(1 << 20):
                f.write(chunk)


def _sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def _safe_extract(zf: zipfile.ZipFile, dest: Path) -> None:
    root = dest.resolve()
    for m in zf.infolist():
        target = (dest / m.filename).resolve()
        if root not in target.parents and target != root:
            raise UpdateError(f"Blocked unsafe path in archive: {m.filename}")
    zf.extractall(dest)


def apply() -> dict:
    mode = install_mode()
    if mode == "packaged":
        raise UpdateError("This is a packaged install. The desktop app updates itself; otherwise download the installer from the release page.")
    if mode == "git-checkout":
        raise UpdateError("This is a git checkout. Update with `git pull` so local changes are not overwritten.")
    info = check()
    if not info.get("available"):
        raise UpdateError("Already up to date")
    ver = info["latest"]
    rel = requests.get(f"https://api.github.com/repos/{repo()}/releases/latest", headers=_headers(), timeout=15).json()
    assets = {a["name"]: {"name": a["name"], "url": a["browser_download_url"], "api_url": a["url"]} for a in rel["assets"]}
    zip_name, sums_name = f"itcenteral-update-{ver}.zip", "SHA256SUMS.txt"
    if zip_name not in assets or sums_name not in assets:
        raise UpdateError(f"Release is missing {zip_name} or {sums_name}")
    work = STAGING / ver
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    zpath, spath = work / zip_name, work / sums_name
    _download(assets[zip_name], zpath)
    _download(assets[sums_name], spath)
    expected = next((ln.split()[0] for ln in spath.read_text().splitlines() if ln.strip().endswith(zip_name)), None)
    if not expected or expected.lower() != _sha256(zpath):
        shutil.rmtree(work, ignore_errors=True)
        raise UpdateError("Checksum verification FAILED - update aborted, nothing was changed.")
    new = work / "new"
    with zipfile.ZipFile(zpath) as zf:
        _safe_extract(zf, new)
    if not (new / "backend" / "app" / "version.py").exists() or not (new / "frontend" / "index.html").exists():
        raise UpdateError("Update package is malformed")
    # backup then swap
    bdir = BACKUPS / __version__
    shutil.rmtree(bdir, ignore_errors=True)
    bdir.mkdir(parents=True)
    for part in ("backend/app", "frontend"):
        shutil.copytree(BASE_DIR / part, bdir / part)
    shutil.copy2(BASE_DIR / "backend" / "requirements.txt", bdir / "requirements.txt")
    try:
        for part in ("backend/app", "frontend"):
            shutil.rmtree(BASE_DIR / part)
            shutil.copytree(new / part, BASE_DIR / part)
        req_new, req_old = new / "backend" / "requirements.txt", BASE_DIR / "backend" / "requirements.txt"
        if req_new.exists():
            changed = (not req_old.exists()) or req_new.read_bytes() != req_old.read_bytes()
            shutil.copy2(req_new, req_old)
            if changed:
                subprocess.run([sys.executable, "-m", "pip", "install", "-q", "-r", str(req_old)], check=True, timeout=900)
    except Exception as e:
        _restore(bdir)
        logger.error("Update failed and was rolled back: %r", e)
        raise UpdateError("Update failed and was rolled back (details are in the server log)")
    shutil.rmtree(work, ignore_errors=True)
    schedule_restart()
    return {"updated_to": ver, "restarting": True}


def _restore(bdir: Path) -> None:
    for part in ("backend/app", "frontend"):
        shutil.rmtree(BASE_DIR / part, ignore_errors=True)
        shutil.copytree(bdir / part, BASE_DIR / part)
    if (bdir / "requirements.txt").exists():
        shutil.copy2(bdir / "requirements.txt", BASE_DIR / "backend" / "requirements.txt")


def rollback() -> dict:
    if install_mode() != "source":
        raise UpdateError("Rollback is only available for source installs")
    if not BACKUPS.exists() or not any(BACKUPS.iterdir()):
        raise UpdateError("No backup available")
    latest = max(BACKUPS.iterdir(), key=lambda p: p.stat().st_mtime)
    _restore(latest)
    schedule_restart()
    return {"restored": latest.name, "restarting": True}


def schedule_restart(delay: float = 1.5) -> None:
    def _go():
        time.sleep(delay)
        os.execv(sys.executable, [sys.executable] + sys.argv)
    threading.Thread(target=_go, daemon=True).start()
