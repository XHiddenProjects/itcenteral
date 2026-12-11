"""Application deployment through the agent: install / update / uninstall packages across mixed-OS fleets.

A package carries one definition per OS family, e.g.
  {"windows": {"type": "msi", "url": "https://...", "sha256": "...", "args": "/qn /norestart"},
   "linux":   {"type": "pkg", "name": "htop"},
   "macos":   {"type": "pkg_url", "url": "https://...", "sha256": "..."}}
Downloads are executed on the target and verified against the SHA-256 recorded here before running.
"""
import hashlib
import json
import logging
import os
import re
import secrets
import shlex
import socket
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import connectors, db
from .errors import UserError, public_message
from .config import DATA_DIR, HOST, MAX_WORKERS, PORT, TLS_CERT, TLS_KEY

PKG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+:@/\-=]{0,127}$")
URL_RE = re.compile(r"^https://[^\s'\"`$;|&<>]+$")
SHA_RE = re.compile(r"^[A-Fa-f0-9]{64}$")
ARGS_RE = re.compile(r"^[A-Za-z0-9 /_.=\-:\\\"]{0,200}$")

TYPES = {
    "windows": ["msi", "exe", "choco", "winget", "ps"],
    "linux": ["pkg", "deb", "rpm", "script"],
    "macos": ["pkg_url", "brew", "script"],
    # phones are never contacted: the app is assigned and appears on the device's own ITCenteral page, where the owner taps Install
    "android": ["play", "apk", "link"],
    "ios": ["appstore", "ipa", "link"],
}
MOBILE = ("android", "ios")
PLAY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")
BUNDLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-]{1,120}$")
# installers that may come from an uploaded file instead of a URL, and the extension each must have
FILE_EXT = {"msi": ".msi", "exe": ".exe", "pkg_url": ".pkg", "deb": ".deb", "rpm": ".rpm", "apk": ".apk", "ipa": ".ipa"}
UPLOAD_DIR = DATA_DIR / "uploads"
MAX_UPLOAD = int(os.getenv("ITCENTERAL_MAX_UPLOAD_MB", "512")) * 1024 * 1024
logger = logging.getLogger("itcenteral.deploy")
_pool = ThreadPoolExecutor(max_workers=MAX_WORKERS)


def validate_defs(defs: dict) -> None:
    if not isinstance(defs, dict) or not defs:
        raise UserError("Package needs at least one OS definition")
    for fam, d in defs.items():
        if fam not in TYPES:
            raise UserError(f"Unknown OS family: {fam}")
        t = d.get("type")
        if t not in TYPES[fam]:
            raise UserError(f"{fam}: type must be one of {TYPES[fam]}")
        if t in FILE_EXT and d.get("file"):  # uploaded installer: the hash comes from the stored file, never from the client
            sha = str(d["file"]).lower()
            row = db.one("SELECT * FROM package_files WHERE sha256=?", (sha,)) if SHA_RE.match(sha) else None
            if not row or not file_path(sha).is_file():
                raise UserError(f"{fam}: the uploaded file is missing. Upload it again.")
            if not row["name"].lower().endswith(FILE_EXT[t]):
                raise UserError(f"{fam}: a {t} package needs a {FILE_EXT[t]} file (got {row['name']})")
            d["file"], d["sha256"], d["filename"] = sha, sha, row["name"]
            d.pop("url", None)
            if d.get("args") and not ARGS_RE.match(d["args"]):
                raise UserError(f"{fam}: installer args contain unsupported characters")
            if t in ("deb", "rpm") and d.get("name") and not PKG_RE.match(d["name"]):
                raise UserError(f"{fam}: invalid package name")
            if t == "ipa":
                if not BUNDLE_RE.match(str(d.get("bundle_id", ""))):
                    raise UserError("ios: the bundle identifier is required (for example com.example.app)")
                d["bundle_version"] = str(d.get("bundle_version") or "1.0")[:20]
                if not re.match(r"^[0-9][0-9.]{0,19}$", d["bundle_version"]):
                    raise UserError("ios: the version must be digits and dots")
                d["title"] = re.sub(r"[\x00-\x1f<>&\"']", "", str(d.get("title") or "App"))[:60] or "App"
        elif t in ("deb", "rpm", "ipa"):
            raise UserError(f"{fam}: {t} packages need an uploaded file")
        elif t == "play":
            if not PLAY_RE.match(d.get("name", "")):
                raise UserError("android: enter the Google Play package name, for example com.slack")
        elif t == "appstore":
            if not re.match(r"^\d{5,12}$", str(d.get("name", ""))):
                raise UserError("ios: enter the numeric App Store ID (the digits after /id in the App Store link)")
        elif t == "link":
            if not URL_RE.match(d.get("url", "")):
                raise UserError(f"{fam}: provide an https link")
        elif t in ("msi", "exe", "pkg_url", "apk"):
            if not URL_RE.match(d.get("url", "")):
                raise UserError(f"{fam}: provide an https URL (no shell metacharacters) or upload a file")
            if not SHA_RE.match(d.get("sha256", "")):
                raise UserError(f"{fam}: sha256 (64 hex chars) is required for downloaded installers")
            if d.get("args") and not ARGS_RE.match(d["args"]):
                raise UserError(f"{fam}: installer args contain unsupported characters")
        elif t in ("pkg", "choco", "winget", "brew"):
            if not PKG_RE.match(d.get("name", "")):
                raise UserError(f"{fam}: invalid package name")
        elif t in ("ps", "script"):
            if not d.get("script") or len(d["script"]) > 20000:
                raise UserError(f"{fam}: script missing or too large")


# ------------------------------------------------------------------ uploaded installers
def file_path(sha: str) -> Path:
    """Where an uploaded installer lives. Only a 64-character hex digest names a file, and the result must stay inside UPLOAD_DIR."""
    sha = str(sha).lower()
    if not SHA_RE.match(sha):
        raise UserError("Invalid file reference")
    base = os.path.realpath(str(UPLOAD_DIR))
    full = os.path.normpath(os.path.join(base, sha))
    if not full.startswith(base + os.sep):
        raise UserError("Invalid file reference")
    return Path(full)


class Uploader:
    """Streams an upload to disk while hashing it, so large installers never sit in memory.
    Content-addressed: the same file is stored once. Use write() per chunk, then finish() (or abort())."""

    def __init__(self, name: str):
        ext = os.path.splitext(name)[1].lower()
        if ext not in FILE_EXT.values():
            raise UserError("Unsupported file type. Allowed: " + ", ".join(sorted(FILE_EXT.values())))
        if not re.match(r"^[\w][\w .+()\-]{0,120}$", name):
            raise UserError("File name may contain only letters, digits, spaces and . _ + ( ) -")
        self.name, self.size, self.h = name, 0, hashlib.sha256()
        UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
        self.tmp = UPLOAD_DIR / f".part-{uuid.uuid4().hex}"
        self.f = open(self.tmp, "wb")

    def write(self, chunk: bytes) -> None:
        self.size += len(chunk)
        if self.size > MAX_UPLOAD:
            raise UserError(f"File is larger than the {MAX_UPLOAD // (1024 * 1024)} MB limit (set ITCENTERAL_MAX_UPLOAD_MB to change it)")
        self.h.update(chunk)
        self.f.write(chunk)

    def abort(self) -> None:
        try:
            self.f.close()
        finally:
            self.tmp.unlink(missing_ok=True)

    def finish(self, actor: str) -> dict:
        self.f.close()
        if self.size == 0:
            self.tmp.unlink(missing_ok=True)
            raise UserError("The file is empty")
        sha = self.h.hexdigest()
        os.replace(self.tmp, file_path(sha))
        try:
            os.chmod(file_path(sha), 0o600)
        except OSError:
            pass
        if db.one("SELECT 1 FROM package_files WHERE sha256=?", (sha,)):
            db.run("UPDATE package_files SET name=?, created=? WHERE sha256=?", (self.name, time.time(), sha))
        else:
            db.run("INSERT INTO package_files(sha256,name,size,created,created_by) VALUES(?,?,?,?,?)", (sha, self.name, self.size, time.time(), actor))
        return {"sha256": sha, "name": self.name, "size": self.size}


def gc_files() -> None:
    """Delete stored files that no package uses (and are not part of a running deployment). Fresh uploads get a day of grace."""
    used = set()
    for r in db.q("SELECT defs FROM packages"):
        try:
            used |= {v.get("file") for v in json.loads(r["defs"]).values() if isinstance(v, dict) and v.get("file")}
        except ValueError:
            continue
    if db.one("SELECT 1 FROM deployments WHERE status='running'"):
        return
    for r in db.q("SELECT sha256, created FROM package_files"):
        if r["sha256"] not in used and time.time() - (r["created"] or 0) > 86400:
            try:
                file_path(r["sha256"]).unlink(missing_ok=True)
            except OSError:
                continue
            db.run("DELETE FROM package_files WHERE sha256=?", (r["sha256"],))


# one-time download links so a Windows device can fetch an uploaded installer from this server
_links: dict[str, dict] = {}
_links_lock = threading.Lock()


def _server_url_for(address: str) -> str:
    from . import config
    pub = str(config.effective()["public_url"]["value"] or "").strip().rstrip("/")
    if pub:  # the configured public address (domain or IP) always wins, so every link matches
        return pub
    if HOST in ("127.0.0.1", "localhost", "::1"):
        raise UserError("Uploaded installers reach Windows devices by downloading from this server, but it only listens on 127.0.0.1. "
                        "Set the listen address to 0.0.0.0 under Settings, then Server (and restart), or use an https URL instead.")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((address, 9))
            ip = s.getsockname()[0]
    except OSError:
        raise UserError("Could not work out which of this server's addresses the device can reach")
    return f"{'https' if (TLS_CERT and TLS_KEY) else 'http'}://{ip}:{PORT}"


def make_link(sha: str, device: dict) -> str:
    base = _server_url_for(device["address"])
    try:
        ips = {a[4][0] for a in socket.getaddrinfo(device["address"], None)}
    except OSError:
        ips = {device["address"]}
    tok = secrets.token_urlsafe(32)
    with _links_lock:
        for k in [k for k, v in _links.items() if v["exp"] < time.time()]:
            del _links[k]
        _links[tok] = {"sha": sha, "ips": ips, "exp": time.time() + 1800, "uses": 2}
    return f"{base}/dl/{tok}"


def make_mobile_link(sha: str, ip: str, base: str, uses: int = 3) -> str:
    """One-time download link for a phone, bound to the address it asked from (used for APK and IPA files)."""
    tok = secrets.token_urlsafe(32)
    with _links_lock:
        _links[tok] = {"sha": sha, "ips": {ip}, "exp": time.time() + 1800, "uses": uses}
    return f"{base}/dl/{tok}"


def make_manifest_link(d: dict, ip: str, base: str) -> str:
    """iOS over-the-air install: a manifest.plist that points at the one-time IPA link. iOS only accepts it over HTTPS."""
    from xml.sax.saxutils import escape as x
    ipa = make_mobile_link(d["file"], ip, base)
    xml = ('<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
           '<plist version="1.0"><dict><key>items</key><array><dict><key>assets</key><array><dict><key>kind</key><string>software-package</string>'
           f'<key>url</key><string>{x(ipa)}</string></dict></array><key>metadata</key><dict><key>bundle-identifier</key><string>{x(d["bundle_id"])}</string>'
           f'<key>bundle-version</key><string>{x(d["bundle_version"])}</string><key>kind</key><string>software</string><key>title</key><string>{x(d["title"])}</string>'
           '</dict></dict></array></dict></plist>')
    tok = secrets.token_urlsafe(32)
    with _links_lock:
        _links[tok] = {"plist": xml, "ips": {ip}, "exp": time.time() + 1800, "uses": 2}
    return f"{base}/dl/{tok}"


def redeem_plist(tok: str, client_ip: str):
    with _links_lock:
        v = _links.get(tok)
        if not v or "plist" not in v or v["exp"] < time.time() or v["uses"] <= 0 or client_ip not in v["ips"]:
            return None
        v["uses"] -= 1
        return v["plist"]


def redeem_link(tok: str, client_ip: str):
    """Returns (path, filename) if the token is valid, unexpired, unused and requested by the device it was made for."""
    with _links_lock:
        v = _links.get(tok)
        if not v or "sha" not in v or v["exp"] < time.time() or v["uses"] <= 0:
            return None
        if client_ip not in v["ips"]:  # only the device the link was made for may use it
            return None
        v["uses"] -= 1
    row = db.one("SELECT name FROM package_files WHERE sha256=?", (v["sha"],))
    p = file_path(v["sha"])
    return (p, row["name"]) if row and p.is_file() else None


def build_command(fam: str, d: dict, action: str, remote: str | None = None, link: str | None = None) -> str:
    """remote = path the file was copied to by the agent (Linux/macOS); link = one-time download URL the agent fetches from."""
    t = d["type"]
    if fam == "windows":
        if t in ("msi", "exe"):
            ext = "msi" if t == "msi" else "exe"
            args = d.get("args") or ("/qn /norestart" if t == "msi" else "/S")
            src = link or d["url"]
            tls = "[Net.ServicePointManager]::ServerCertificateValidationCallback={$true};" if link and link.startswith("https") else ""
            dl = (f"$f=Join-Path $env:TEMP ('od_'+[guid]::NewGuid().ToString('N')+'.{ext}');{tls}"
                  f"Invoke-WebRequest -UseBasicParsing -Uri '{src}' -OutFile $f;"
                  f"if((Get-FileHash $f -Algorithm SHA256).Hash -ne '{d['sha256'].upper()}'){{Remove-Item $f -Force;throw 'SHA256 mismatch - aborting'}};")
            if action == "uninstall":
                if t != "msi":
                    raise UserError("Uninstall for exe packages requires a 'ps' definition")
                return dl + "$p=Start-Process msiexec.exe -ArgumentList @('/x',$f,'/qn','/norestart') -Wait -PassThru;Remove-Item $f -Force;exit $p.ExitCode"
            run = (f"$p=Start-Process msiexec.exe -ArgumentList @('/i',$f,{','.join(repr(a) for a in args.split())}) -Wait -PassThru;"
                   if t == "msi" else
                   f"$p=Start-Process $f -ArgumentList '{args}' -Wait -PassThru;")
            return dl + run + "Remove-Item $f -Force;exit $p.ExitCode"
        if t == "choco":
            verb = {"install": "install", "update": "upgrade", "uninstall": "uninstall"}[action]
            return f"choco {verb} {d['name']} -y --no-progress"
        if t == "winget":
            verb = {"install": "install", "update": "upgrade", "uninstall": "uninstall"}[action]
            return f"winget {verb} --id {d['name']} --silent --accept-source-agreements --accept-package-agreements"
        return d["script"]
    if fam == "linux":
        if t == "pkg":
            n = shlex.quote(d["name"])
            inst = {"install": f"apt-get install -y {n}", "update": f"apt-get install -y --only-upgrade {n}",
                    "uninstall": f"apt-get remove -y {n}"}[action]
            dnf = {"install": f"dnf install -y {n}", "update": f"dnf upgrade -y {n}", "uninstall": f"dnf remove -y {n}"}[action]
            zyp = {"install": f"zypper -n install {n}", "update": f"zypper -n update {n}", "uninstall": f"zypper -n remove {n}"}[action]
            apk = {"install": f"apk add {n}", "update": f"apk upgrade {n}", "uninstall": f"apk del {n}"}[action]
            return (f"if command -v apt-get >/dev/null; then export DEBIAN_FRONTEND=noninteractive; apt-get update -qq; {inst}; "
                    f"elif command -v dnf >/dev/null; then {dnf}; elif command -v zypper >/dev/null; then {zyp}; "
                    f"elif command -v apk >/dev/null; then {apk}; else echo 'No supported package manager'; exit 3; fi")
        if t in ("deb", "rpm"):
            q = shlex.quote(remote or "")
            chk = f"echo '{d['sha256'].lower()}  '{q} | sha256sum -c -"
            if action == "uninstall":
                if not d.get("name"):
                    raise UserError("Uninstalling a .deb/.rpm package needs the package name (set it on the package)")
                n = shlex.quote(d["name"])
                return f"rm -f {q}; " + (f"dpkg -r {n}" if t == "deb" else f"rpm -e {n}")
            inst = (f"if command -v apt-get >/dev/null; then DEBIAN_FRONTEND=noninteractive apt-get install -y {q}; else dpkg -i {q}; fi"
                    if t == "deb" else
                    f"if command -v dnf >/dev/null; then dnf install -y {q}; elif command -v zypper >/dev/null; then zypper -n --no-gpg-checks install {q}; else rpm -Uvh {q}; fi")
            return f"{chk} && {{ {inst}; }}; rc=$?; rm -f {q}; exit $rc"
        return d["script"]
    if fam == "macos":
        if t == "pkg_url":
            if action != "install" and action != "update":
                raise UserError("Uninstall for pkg packages requires a 'script' definition")
            if remote:
                q = shlex.quote(remote)
                return f"echo '{d['sha256'].lower()}  '{q} | shasum -a 256 -c - && installer -pkg {q} -target /; rc=$?; rm -f {q}; exit $rc"
            return (f"f=$(mktemp /tmp/od_XXXXXX.pkg) && curl -fsSL -o \"$f\" {shlex.quote(d['url'])} && "
                    f"echo '{d['sha256'].lower()}  '\"$f\" | shasum -a 256 -c - && installer -pkg \"$f\" -target /; rc=$?; rm -f \"$f\"; exit $rc")
        if t == "brew":
            n = shlex.quote(d["name"])
            verb = {"install": "install", "update": "upgrade", "uninstall": "uninstall"}[action]
            return (f"B=$(ls /opt/homebrew/bin/brew /usr/local/bin/brew 2>/dev/null | head -1); [ -n \"$B\" ] || {{ echo 'Homebrew not installed'; exit 3; }}; "
                    f"O=$(stat -f%Su \"$(dirname \"$B\")\"); sudo -u \"$O\" \"$B\" {verb} {n}")
        return d["script"]
    raise UserError("Unsupported OS")


def _assign_mobile(dep_id: int, run_id: int, device: dict, action: str) -> None:
    """Phones are not contacted. The app is assigned to the device and shown on its ITCenteral page with an Install button."""
    if action == "uninstall":
        raise UserError("A phone's apps cannot be removed from here without an MDM. Ask the owner to remove it, or use your MDM.")
    pkg = db.one("SELECT package_id FROM deployments WHERE id=?", (dep_id,))
    db.run("DELETE FROM mobile_apps WHERE device_id=? AND package_id=?", (device["id"], pkg["package_id"]))
    db.insert("mobile_apps", device_id=device["id"], package_id=pkg["package_id"], run_id=run_id, created=time.time())
    db.update("deployment_runs", run_id, status="success", rc=0, finished=time.time(),
              output="Assigned. It now appears under “Apps from your IT team” on this device's ITCenteral page; the owner taps Install.")


def _run_one(dep_id: int, run_id: int, device: dict, defs: dict, action: str) -> None:
    db.update("deployment_runs", run_id, status="running", started=time.time())
    try:
        d = defs.get(device["os_family"])
        if not d:
            raise UserError(f"Package has no definition for {device['os_family']}")
        if device["os_family"] in MOBILE:
            _assign_mobile(dep_id, run_id, device, action)
            return
        fam, remote, link = device["os_family"], None, None
        uploaded = bool(d.get("file")) and not (action == "uninstall" and d["type"] in ("deb", "rpm"))
        if uploaded:
            if not file_path(d["file"]).is_file():
                raise UserError("The uploaded installer is no longer on the server. Edit the package and upload it again.")
            link = make_link(d["file"], device)
            if fam != "windows":
                remote = f"/tmp/od_{uuid.uuid4().hex[:12]}{FILE_EXT[d['type']]}"
        cmd = build_command(fam, d, action, remote=remote, link=link)
        if remote:   # the agent downloads the installer from this server (one-time link); the command verifies its SHA-256 before installing
            cmd = f"curl -fsSLk -o {shlex.quote(remote)} {shlex.quote(link)} && chmod 600 {shlex.quote(remote)} || exit 4\n" + cmd
        c = connectors.connect(device)
        try:
            r = c.run(cmd, timeout=1800, sudo=True)
        finally:
            c.close()
        ok = r.rc in (0, 3010)  # 3010 = success, reboot required
        out = (r.out + ("\n" + r.err if r.err else ""))[-8000:]
        if r.rc == 3010:
            out += "\n[reboot required]"
        db.update("deployment_runs", run_id, status="success" if ok else "failed", rc=r.rc, output=out, finished=time.time())
    except Exception as e:
        logger.warning("deployment %s failed on %s: %r", dep_id, device["name"], e)
        db.update("deployment_runs", run_id, status="failed", rc=-1, output=public_message(e)[:2000], finished=time.time())
    finally:
        left = db.one("SELECT COUNT(*) n FROM deployment_runs WHERE deployment_id=? AND status IN ('pending','running')", (dep_id,))
        if left and left["n"] == 0:
            bad = db.one("SELECT COUNT(*) n FROM deployment_runs WHERE deployment_id=? AND status='failed'", (dep_id,))
            db.update("deployments", dep_id, status="partial" if bad["n"] else "success", finished=time.time())


def start(package: dict, action: str, devices: list[dict], actor: str) -> int:
    if action not in ("install", "update", "uninstall"):
        raise UserError("Bad action")
    defs = json.loads(package["defs"])
    dep_id = db.insert("deployments", package_id=package["id"], package_name=package["name"], action=action,
                       created_by=actor, created=time.time(), status="running")
    for dev in devices:
        rid = db.insert("deployment_runs", deployment_id=dep_id, device_id=dev["id"], device_name=dev["name"], status="pending")
        _pool.submit(_run_one, dep_id, rid, dev, defs, action)
    return dep_id
