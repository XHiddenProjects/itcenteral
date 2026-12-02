"""Agentless application deployment: install / update / uninstall packages across mixed-OS fleets.

A package carries one definition per OS family, e.g.
  {"windows": {"type": "msi", "url": "https://...", "sha256": "...", "args": "/qn /norestart"},
   "linux":   {"type": "pkg", "name": "htop"},
   "macos":   {"type": "pkg_url", "url": "https://...", "sha256": "..."}}
Downloads are executed on the target and verified against the SHA-256 recorded here before running.
"""
import json
import logging
import re
import shlex
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from . import connectors, db
from .errors import UserError, public_message
from .config import MAX_WORKERS

PKG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+:@/\-=]{0,127}$")
URL_RE = re.compile(r"^https://[^\s'\"`$;|&<>]+$")
SHA_RE = re.compile(r"^[A-Fa-f0-9]{64}$")
ARGS_RE = re.compile(r"^[A-Za-z0-9 /_.=\-:\\\"]{0,200}$")

TYPES = {
    "windows": ["msi", "exe", "choco", "winget", "ps"],
    "linux": ["pkg", "script"],
    "macos": ["pkg_url", "brew", "script"],
}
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
        if t in ("msi", "exe", "pkg_url"):
            if not URL_RE.match(d.get("url", "")):
                raise UserError(f"{fam}: url must be https and contain no shell metacharacters")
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


def build_command(fam: str, d: dict, action: str) -> str:
    t = d["type"]
    if fam == "windows":
        if t in ("msi", "exe"):
            ext = "msi" if t == "msi" else "exe"
            args = d.get("args") or ("/qn /norestart" if t == "msi" else "/S")
            dl = (f"$f=Join-Path $env:TEMP ('od_'+[guid]::NewGuid().ToString('N')+'.{ext}');"
                  f"Invoke-WebRequest -UseBasicParsing -Uri '{d['url']}' -OutFile $f;"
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
        return d["script"]
    if fam == "macos":
        if t == "pkg_url":
            if action != "install" and action != "update":
                raise UserError("Uninstall for pkg packages requires a 'script' definition")
            return (f"f=$(mktemp /tmp/od_XXXXXX.pkg) && curl -fsSL -o \"$f\" {shlex.quote(d['url'])} && "
                    f"echo '{d['sha256'].lower()}  '\"$f\" | shasum -a 256 -c - && installer -pkg \"$f\" -target /; rc=$?; rm -f \"$f\"; exit $rc")
        if t == "brew":
            n = shlex.quote(d["name"])
            verb = {"install": "install", "update": "upgrade", "uninstall": "uninstall"}[action]
            return (f"B=$(ls /opt/homebrew/bin/brew /usr/local/bin/brew 2>/dev/null | head -1); [ -n \"$B\" ] || {{ echo 'Homebrew not installed'; exit 3; }}; "
                    f"O=$(stat -f%Su \"$(dirname \"$B\")\"); sudo -u \"$O\" \"$B\" {verb} {n}")
        return d["script"]
    raise UserError("Unsupported OS")


def _run_one(dep_id: int, run_id: int, device: dict, defs: dict, action: str) -> None:
    db.update("deployment_runs", run_id, status="running", started=time.time())
    try:
        d = defs.get(device["os_family"])
        if not d:
            raise UserError(f"Package has no definition for {device['os_family']}")
        cmd = build_command(device["os_family"], d, action)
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
