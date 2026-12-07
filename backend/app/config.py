"""Runtime configuration. Everything is overridable with environment variables."""
import json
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
CONFIG_FILE = DATA_DIR / "config.json"

# Settings editable from the UI (Settings > Server). Precedence: environment variable > config.json > default.
# DATA_DIR is bootstrap-only (the config file lives inside it) and the update repository is deliberately fixed.
EDITABLE = {
    "host": ("ITCENTERAL_HOST", "127.0.0.1", str),
    "port": ("ITCENTERAL_PORT", 8787, int),
    "session_hours": ("ITCENTERAL_SESSION_HOURS", 8, int),
    "workers": ("ITCENTERAL_WORKERS", 16, int),
    "allow_public_scan": ("ITCENTERAL_ALLOW_PUBLIC_SCAN", False, bool),
    "log_level": ("ITCENTERAL_LOG_LEVEL", "INFO", str),
    "tls_cert": ("ITCENTERAL_TLS_CERT", "", str),
    "tls_key": ("ITCENTERAL_TLS_KEY", "", str),
    "public_url": ("ITCENTERAL_PUBLIC_URL", "", str),  # the address (domain or IP) every link and command should use
}


def _file_values() -> dict:
    try:
        data = json.loads(CONFIG_FILE.read_text("utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _coerce(kind, raw):
    if kind is bool:
        return raw if isinstance(raw, bool) else str(raw).strip().lower() in ("1", "true", "yes", "on")
    return kind(raw)


def effective() -> dict:
    """{key: {value, source, env}} where source is env | file | default."""
    f, out = _file_values(), {}
    for key, (env, default, kind) in EDITABLE.items():
        try:
            if os.getenv(env) not in (None, ""):
                out[key] = {"value": _coerce(kind, os.getenv(env)), "source": "env", "env": env}
            elif key in f:
                out[key] = {"value": _coerce(kind, f[key]), "source": "file", "env": env}
            else:
                out[key] = {"value": default, "source": "default", "env": env}
        except (TypeError, ValueError):
            out[key] = {"value": default, "source": "default", "env": env}
    return out


def save_file_values(values: dict) -> None:
    cur = _file_values()
    cur.update(values)
    tmp = CONFIG_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(cur, indent=2), "utf-8")
    os.replace(tmp, CONFIG_FILE)


_cfg = effective()
HOST = _cfg["host"]["value"]  # bind to localhost by default
PORT = _cfg["port"]["value"]
LOG_LEVEL = str(_cfg["log_level"]["value"]).upper()
TLS_CERT = _cfg["tls_cert"]["value"]
TLS_KEY = _cfg["tls_key"]["value"]
LOG_DIR = DATA_DIR / "logs"
LOG_DIR.mkdir(exist_ok=True)
PLUGIN_DIR = DATA_DIR / "plugins"
PLUGIN_DIR.mkdir(exist_ok=True)

FROZEN = bool(getattr(sys, "frozen", False))  # True when running from a PyInstaller bundle
if FROZEN:
    BASE_DIR = Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
    FRONTEND_DIR = BASE_DIR / "frontend"
else:
    BASE_DIR = Path(__file__).resolve().parents[2]
    FRONTEND_DIR = BASE_DIR / "frontend"

SESSION_HOURS = _cfg["session_hours"]["value"]
MAX_WORKERS = _cfg["workers"]["value"]
ALLOW_PUBLIC_SCAN = _cfg["allow_public_scan"]["value"]
BUILTIN_PLUGIN_DIR = BASE_DIR / "plugins"
