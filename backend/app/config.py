"""Runtime configuration. Everything is overridable with environment variables."""
import os
import sys
from pathlib import Path

from .version import __version__  # noqa: F401

APP_NAME = "ITCenteral"
GITHUB_REPO = os.getenv("ITCENTERAL_REPO", "XHiddenProjects/itcenteral")  # owner/repo, editable in Settings -> Updates
DATA_DIR = Path(os.getenv("ITCENTERAL_DATA", str(Path.home() / ".itcenteral")))
DATA_DIR.mkdir(parents=True, exist_ok=True)
try:
    os.chmod(DATA_DIR, 0o700)
except OSError:
    pass

DB_PATH = DATA_DIR / "itcenteral.db"
HOST = os.getenv("ITCENTERAL_HOST", "127.0.0.1")  # bind to localhost by default
PORT = int(os.getenv("ITCENTERAL_PORT", "8787"))

FROZEN = bool(getattr(sys, "frozen", False))  # True when running from a PyInstaller bundle
if FROZEN:
    BASE_DIR = Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
    FRONTEND_DIR = BASE_DIR / "frontend"
else:
    BASE_DIR = Path(__file__).resolve().parents[2]
    FRONTEND_DIR = BASE_DIR / "frontend"

SESSION_HOURS = int(os.getenv("ITCENTERAL_SESSION_HOURS", "8"))
MAX_WORKERS = int(os.getenv("ITCENTERAL_WORKERS", "16"))
ALLOW_PUBLIC_SCAN = os.getenv("ITCENTERAL_ALLOW_PUBLIC_SCAN", "0") == "1"
