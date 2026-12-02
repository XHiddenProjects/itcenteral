"""Stamp one version into the backend and the desktop package: python scripts/set_version.py 1.2.3 (a leading v is accepted)."""
import json
import re
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
ver = sys.argv[1].lstrip("vV") if len(sys.argv) > 1 else ""
if not re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?", ver):
    sys.exit("usage: set_version.py MAJOR.MINOR.PATCH")

(root / "backend/app/version.py").write_text(f'__version__ = "{ver}"\n')
pkg = root / "electron/package.json"
data = json.loads(pkg.read_text())
data["version"] = ver
pkg.write_text(json.dumps(data, indent=2) + "\n")
print("version set to", ver)
