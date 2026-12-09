"""Whole-operating-system backup of the machine ITCenteral runs on (the "full server" part of a backup), for Windows, Linux and macOS.

* Windows: Windows Server Backup (`wbadmin`): a bare-metal-recovery image of every fixed volume plus system state, written to another
  volume or a network share. wbadmin keeps its own versions; the retention policy is applied with `wbadmin delete backup`.
* Linux: a tar archive of every local filesystem (ownership, permissions, ACLs and extended attributes preserved; pseudo filesystems,
  network mounts and the backup folders skipped) together with the partition table, mounts and package list needed to rebuild it.
* macOS: Time Machine (`tmutil startbackup`) when a destination is configured, otherwise a tar archive of the data volume.

Capturing everything needs administrator / root rights; the checks below say so plainly instead of producing a partial backup.
"""
import ctypes
import gzip
import logging
import os
import platform
import re
import shutil
import subprocess
import time
from pathlib import Path

from .errors import UserError

logger = logging.getLogger("itcenteral.osbackup")
SYSTEM = platform.system()  # Windows | Linux | Darwin
LOCAL_FS = {"ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "vfat", "exfat", "ntfs", "ntfs3", "jfs", "reiserfs", "apfs", "hfs", "fuseblk"}
SKIP_PREFIXES = ("/proc", "/sys", "/dev", "/run", "/tmp", "/var/tmp", "/mnt", "/media", "/var/lib/docker", "/var/lib/containers", "/snap")


def host_label() -> str:
    return {"Windows": "Windows", "Linux": "Linux", "Darwin": "macOS"}.get(SYSTEM, SYSTEM)


def is_elevated() -> bool:
    try:
        if SYSTEM == "Windows":
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:  # noqa: BLE001
        return False


def _run(cmd: list[str], timeout: int = 60) -> str:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="replace")
        return (r.stdout + (("\n" + r.stderr) if r.stderr.strip() else "")).strip()
    except (OSError, subprocess.SubprocessError) as e:
        return f"({cmd[0]} unavailable: {type(e).__name__})"


def _ps(script: str, timeout: int = 120) -> str:
    return _run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script], timeout)


def readiness() -> dict:
    """What the Server page shows next to the full-server option."""
    out = {"os": host_label(), "elevated": is_elevated(), "ready": True, "notes": []}
    if not out["elevated"]:
        out["ready"] = False
        out["notes"].append({"Windows": "ITCenteral is not running as administrator, so it cannot image the system volume. Run it as a service or elevated.",
                             "Linux": "ITCenteral is not running as root. Run the service as root, or allow passwordless sudo for tar.",
                             "Darwin": "ITCenteral is not running as root with Full Disk Access."}.get(SYSTEM, "Administrator rights are needed."))
        if SYSTEM == "Linux" and _sudo_ok():
            out["ready"], out["notes"] = True, ["Using passwordless sudo for tar."]
    if SYSTEM == "Windows" and not shutil.which("wbadmin"):
        out["ready"] = False
        out["notes"].append("Windows Server Backup (wbadmin) is not installed. On Windows Server: Install-WindowsFeature Windows-Server-Backup.")
    if SYSTEM == "Linux" and not shutil.which("tar"):
        out["ready"] = False
        out["notes"].append("tar is not installed.")
    return out


def _sudo_ok() -> bool:
    return bool(shutil.which("sudo")) and subprocess.run(["sudo", "-n", "tar", "--version"], capture_output=True).returncode == 0


# --------------------------------------------------------------------------- what is needed to rebuild the machine
def system_info() -> dict[str, str]:
    """Plain-text facts stored inside the backup next to the image: partitions, mounts, installed software, network, drivers."""
    info: dict[str, str] = {"about.txt": f"Captured {time.strftime('%Y-%m-%d %H:%M:%S %z')} on {platform.node()}\n{platform.platform()}\n"}
    if SYSTEM == "Linux":
        info["os-release.txt"] = Path("/etc/os-release").read_text(errors="replace") if Path("/etc/os-release").exists() else ""
        info["lsblk.txt"] = _run(["lsblk", "-J", "-O"]) if shutil.which("lsblk") else ""
        if shutil.which("sfdisk"):
            disks = re.findall(r"^(\S+)\s+disk", _run(["lsblk", "-ndo", "NAME,TYPE"]), re.M)
            info["partition-tables.txt"] = "\n".join(f"### /dev/{d}\n{_run(['sfdisk', '-d', '/dev/' + d])}" for d in disks[:8])
        info["blkid.txt"] = _run(["blkid"]) if shutil.which("blkid") else ""
        for f in ("/etc/fstab", "/etc/hostname", "/etc/machine-id"):
            if Path(f).exists():
                info["etc-" + Path(f).name + ".txt"] = Path(f).read_text(errors="replace")
        for cmd, nm in ((["dpkg", "--get-selections"], "packages-dpkg.txt"), (["rpm", "-qa"], "packages-rpm.txt"), (["pacman", "-Qe"], "packages-pacman.txt")):
            if shutil.which(cmd[0]):
                info[nm] = _run(cmd, 120)
        info["network.txt"] = _run(["ip", "-d", "addr"]) if shutil.which("ip") else ""
        info["services.txt"] = _run(["systemctl", "list-unit-files", "--state=enabled", "--no-pager"]) if shutil.which("systemctl") else ""
    elif SYSTEM == "Darwin":
        info["sw_vers.txt"] = _run(["sw_vers"])
        info["diskutil.txt"] = _run(["diskutil", "list"])
        info["hardware.txt"] = _run(["system_profiler", "SPHardwareDataType", "SPStorageDataType", "SPNetworkDataType"], 120)
        info["packages.txt"] = _run(["pkgutil", "--pkgs"])
        info["brew.txt"] = _run(["brew", "list", "--versions"]) if shutil.which("brew") else ""
        info["apps.txt"] = "\n".join(sorted(p.name for p in Path("/Applications").glob("*.app")))
    elif SYSTEM == "Windows":
        info["systeminfo.txt"] = _run(["systeminfo"], 120)
        info["disks.txt"] = _ps("Get-Disk | Format-List *; Get-Partition | Format-List *; Get-Volume | Format-List *")
        info["software.txt"] = _ps("Get-ItemProperty 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' | Select DisplayName,DisplayVersion,Publisher | Sort DisplayName | Format-Table -Auto | Out-String -Width 220")
        info["drivers.txt"] = _run(["driverquery", "/v", "/fo", "csv"], 120)
        info["network.txt"] = _run(["ipconfig", "/all"])
        info["services.txt"] = _ps("Get-Service | Select Name,Status,StartType | Format-Table -Auto | Out-String -Width 200")
        info["boot.txt"] = _run(["bcdedit", "/enum", "all"])
    return {k: v for k, v in info.items() if v}


# --------------------------------------------------------------------------- Windows (wbadmin)
def _win_volumes(exclude: str) -> list[str]:
    out = _ps("(Get-Volume | Where-Object { $_.DriveType -eq 'Fixed' -and $_.DriveLetter }).DriveLetter -join ','")
    letters = [x + ":" for x in out.strip().split(",") if re.fullmatch(r"[A-Za-z]", x or "")]
    return [v for v in letters if v.upper() != exclude.upper()] or ["C:"]


def valid_win_target(t: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z]:\\?|\\\\[A-Za-z0-9._\-]+\\[A-Za-z0-9._$\- ]+(\\[A-Za-z0-9._$\- ]+)*", t or ""))


def wbadmin_command(target: str, volumes: list[str]) -> list[str]:
    """Bare-metal recovery: every volume given, all critical (boot/system/recovery) volumes and the system state."""
    return ["wbadmin", "start", "backup", f"-backupTarget:{target.rstrip(chr(92)) if len(target) > 3 else target}",
            "-include:" + ",".join(volumes), "-allCritical", "-systemState", "-vssFull", "-quiet"]


def capture_windows(dest: Path, stem: str, target: str, keep: int, log) -> Path:
    if not shutil.which("wbadmin"):
        raise UserError("Windows Server Backup (wbadmin) is not installed on this server")
    if not valid_win_target(target):
        raise UserError("Set the Windows image target: another drive such as E:, or a share such as \\\\nas\\backups (the system drive cannot be its own target)")
    vols = _win_volumes(target[:2] if target[1:2] == ":" else "")
    if target[1:2] == ":" and target[:1].upper() == os.environ.get("SystemDrive", "C:")[:1].upper():
        raise UserError("The image target cannot be the system drive")
    cmd = wbadmin_command(target, vols)
    log("Running Windows Server Backup: " + " ".join(cmd))
    r = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=24 * 3600)
    text = (r.stdout + r.stderr).strip()
    if r.returncode != 0:
        logger.warning("wbadmin failed (%s): %s", r.returncode, text[-1500:])
        raise UserError("Windows Server Backup failed (exit %s). The last lines: %s" % (r.returncode, " | ".join(text.splitlines()[-4:])[:500]))
    if keep > 0:
        _run(["wbadmin", "delete", "backup", f"-keepVersions:{keep}", "-quiet"], 3600)
    marker = dest / f"{stem}-os.txt"
    marker.write_text(f"Windows Server Backup image written to {target}\nVolumes: {', '.join(vols)} + system state + all critical volumes\n\n{text[-6000:]}\n")
    return marker


# --------------------------------------------------------------------------- Linux / macOS (tar)
def _mounts() -> list[str]:
    paths = []
    try:
        for ln in Path("/proc/self/mounts").read_text().splitlines():
            _dev, mp, fs = ln.split()[:3]
            mp = mp.replace("\\040", " ")
            if fs in LOCAL_FS and not mp.startswith(SKIP_PREFIXES) and mp not in paths:
                paths.append(mp)
    except OSError:
        pass
    return sorted(paths or ["/"], key=lambda x: (x.count("/"), x))


def tar_command(skip: list[str], paths: list[str], flags: list[str]) -> list[str]:
    excl = [f"--exclude={x.lstrip('/')}" for x in skip]
    rel = [p.lstrip("/") or "." for p in paths]
    return ["tar", "-C", "/", "--create", "--file", "-", "--numeric-owner", "--one-file-system", "--warning=no-file-changed", "--ignore-failed-read", *flags, *excl, *rel]


def capture_tar(dest: Path, stem: str, skip_dirs: list[str], log) -> Path:
    out = dest / f"{stem}-os.tar.gz.part"
    if SYSTEM == "Darwin":
        data = "/System/Volumes/Data" if Path("/System/Volumes/Data").exists() else "/"
        paths, flags = [data], []
        skip = [data + "/Volumes", data + "/private/var/vm", data + "/.Spotlight-V100", data + "/.fseventsd", "/dev"]
        tmpl = ["tar", "-C", "/", "-cf", "-"] + [f"--exclude={x.lstrip('/')}" for x in skip + skip_dirs] + [p.lstrip("/") or "." for p in paths]
        cmds = [tmpl]
    else:
        skip = ["/proc", "/sys", "/dev", "/run", "/tmp", "/var/tmp", "/swapfile", "/swap.img", "/lost+found", *skip_dirs]
        base = _mounts()
        cmds = [tar_command(skip, base, ["--xattrs", "--acls", "--selinux"]), tar_command(skip, base, [])]  # the second for busybox / old tar
    prefix = [] if is_elevated() else (["sudo", "-n"] if SYSTEM == "Linux" and _sudo_ok() else None)
    if prefix is None:
        raise UserError("Capturing the whole operating system needs root. Run the ITCenteral service as root (or allow passwordless sudo for tar).")
    last_err = ""
    for cmd in cmds:
        log("Archiving the operating system: " + " ".join(cmd[:8]) + " ...")
        p = subprocess.Popen(prefix + cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        with gzip.open(out, "wb", compresslevel=6) as gz:
            shutil.copyfileobj(p.stdout, gz, 4 * 1024 * 1024)
        err = p.stderr.read().decode(errors="replace")
        rc = p.wait()
        if rc in (0, 1):  # 1 = some files changed while being read, which is normal on a running system
            final = dest / f"{stem}-os.tar.gz"
            os.replace(out, final)
            return final
        last_err = err
        if not re.search(r"unrecognized option|unknown option|invalid option", err, re.I):
            break
    out.unlink(missing_ok=True)
    logger.warning("tar failed: %s", last_err[-1500:])
    raise UserError("Archiving the operating system failed; details are in the server log")


def macos_timemachine(log) -> bool:
    try:
        if "Name" not in _run(["tmutil", "destinationinfo"]):
            return False
        log("Starting Time Machine backup")
        r = subprocess.run(["tmutil", "startbackup", "--block"], capture_output=True, text=True, timeout=24 * 3600)
        return r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def capture_image(dest: Path, stem: str, target: str, keep: int, skip_dirs: list[str], log) -> Path:
    """Create the operating-system part of a full-server backup in `dest`; returns the file that represents it."""
    dest.mkdir(parents=True, exist_ok=True)
    if SYSTEM == "Windows":
        return capture_windows(dest, stem, target, keep, log)
    if SYSTEM == "Darwin" and not target and macos_timemachine(log):
        marker = dest / f"{stem}-os.txt"
        marker.write_text("A Time Machine backup of this Mac was made with tmutil.\n")
        return marker
    return capture_tar(dest, stem, skip_dirs, log)
