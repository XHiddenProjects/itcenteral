"""What this server's own operating system needs before it can back itself up (the scripts themselves are in `bkscripts`)."""
import ctypes
import os
import platform
import shutil

SYSTEM = platform.system()  # Windows | Linux | Darwin


def host_label() -> str:
    return {"Windows": "Windows", "Linux": "Linux", "Darwin": "macOS"}.get(SYSTEM, SYSTEM)


def is_elevated() -> bool:
    try:
        if SYSTEM == "Windows":
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:  # noqa: BLE001
        return False


def readiness() -> dict:
    """What the Server page shows next to the full-server option."""
    out = {"os": host_label(), "family": {"Windows": "windows", "Darwin": "macos"}.get(SYSTEM, "linux"), "elevated": is_elevated(), "ready": True, "notes": []}
    if not out["elevated"]:
        out["ready"] = False
        out["notes"].append({"Windows": "ITCenteral is not running as administrator, so it cannot image the system volume. Run it as a service or elevated.",
                             "Linux": "ITCenteral is not running as root, so it can only back up files it can read. Run the service as root for full-server backups.",
                             "Darwin": "ITCenteral is not running as root with Full Disk Access."}.get(SYSTEM, "Administrator rights are needed."))
    if SYSTEM == "Windows" and not shutil.which("wbadmin"):
        out["ready"] = False
        out["notes"].append("Windows Server Backup (wbadmin) is not installed. On Windows Server: Install-WindowsFeature Windows-Server-Backup.")
    if SYSTEM != "Windows" and not shutil.which("tar"):
        out["ready"] = False
        out["notes"].append("tar is not installed.")
    return out
