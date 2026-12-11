"""Freeze the backend + UI into a single-folder executable with PyInstaller (same command on Windows, macOS, Linux).

Output: build/backend/itcenteral-server/  (contains itcenteral-server[.exe])
"""
import os
import shutil
import sys
from pathlib import Path

import PyInstaller.__main__ as pyi

root = Path(__file__).resolve().parents[1]
out = root / "build"
shutil.rmtree(out, ignore_errors=True)

hidden = [
    "uvicorn.logging", "uvicorn.loops.auto", "uvicorn.loops.asyncio", "uvicorn.protocols.http.auto", "uvicorn.protocols.http.h11_impl",
    "uvicorn.protocols.websockets.auto", "uvicorn.lifespan.on", "uvicorn.lifespan.off",
    "cryptography.hazmat.backends.openssl", "ldap3.utils.ntlm",
]
args = [
    str(root / "backend" / "run.py"), "--noconfirm", "--clean", "--onedir", "--name", "itcenteral-server",
    "--distpath", str(out / "backend"), "--workpath", str(out / "work"), "--specpath", str(out),
    "--paths", str(root / "backend"),
    "--add-data", f"{root / 'frontend'}{os.pathsep}frontend",
    "--add-data", f"{root / 'plugins'}{os.pathsep}plugins",
    "--add-data", f"{root / 'backend' / 'app' / 'agent_files'}{os.pathsep}app/agent_files",
    "--collect-submodules", "dns",
    "--collect-submodules", "ldap3", "--collect-submodules", "paramiko",
    # pkg_resources' runtime hook needs vendored deps that are not bundled; nothing in ITCenteral uses it.
    "--exclude-module", "pkg_resources", "--exclude-module", "setuptools",
]
for h in hidden:
    args += ["--hidden-import", h]
pyi.run(args)

exe = out / "backend" / "itcenteral-server" / ("itcenteral-server.exe" if sys.platform == "win32" else "itcenteral-server")
if not exe.exists():
    sys.exit(f"build failed: {exe} missing")
print("built", exe)
