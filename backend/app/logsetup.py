"""File logging: the server log lives in <data dir>/logs/itcenteral.log (rotated) so failures can be investigated."""
import logging
import logging.handlers
from pathlib import Path

from .config import LOG_DIR, LOG_LEVEL

LOG_FILE: Path = LOG_DIR / "itcenteral.log"
_done = False


def setup() -> None:
    global _done
    if _done:
        return
    _done = True
    level = getattr(logging, LOG_LEVEL, logging.INFO)
    fmt = logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    fh = logging.handlers.RotatingFileHandler(LOG_FILE, maxBytes=2_000_000, backupCount=5, encoding="utf-8")
    fh.setFormatter(fmt)
    for name in ("itcenteral", "uvicorn.error"):
        lg = logging.getLogger(name)
        lg.setLevel(level)
        lg.addHandler(fh)
    root = logging.getLogger("itcenteral")
    if not any(isinstance(h, logging.StreamHandler) and not isinstance(h, logging.FileHandler) for h in root.handlers):
        sh = logging.StreamHandler()
        sh.setFormatter(fmt)
        root.addHandler(sh)


def tail(lines: int = 300, needle: str = "", level: str = "") -> list[str]:
    try:
        size = LOG_FILE.stat().st_size
        with open(LOG_FILE, "rb") as f:
            f.seek(max(0, size - 1_000_000))
            text = f.read().decode("utf-8", "replace")
    except OSError:
        return []
    out = text.splitlines()
    if size > 1_000_000:
        out = out[1:]
    # keep traceback continuation lines with the record they belong to
    records: list[str] = []
    for ln in out:
        if ln[:4].isdigit() and ln[4:5] == "-" or not records:
            records.append(ln)
        else:
            records[-1] += "\n" + ln
    if level:
        records = [r for r in records if f" {level.upper():<7}" in r[:40]]
    if needle:
        records = [r for r in records if needle.lower() in r.lower()]
    return records[-max(1, min(lines, 2000)):]
