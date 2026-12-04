"""Host-name normalisation and local interface discovery."""
import ipaddress
import platform
import re
import socket
import subprocess
from pathlib import Path

_MAC = re.compile(r"^[0-9a-f]{2}([:\-][0-9a-f]{2}){5}$", re.I)


def is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address((s or "").strip())
        return True
    except ValueError:
        return False


def short_name(name: str) -> str:
    """The computer's own name: 'PC01.corp.example.com' -> 'PC01'. IP addresses and blanks pass through."""
    n = (name or "").strip().strip(".")
    if not n or is_ip(n):
        return n
    if n.lower().endswith((".local", ".lan", ".home", ".localdomain")) and "." in n:
        n = n.rsplit(".", 1)[0]
    return n.split(".")[0]


def norm_mac(m: str) -> str:
    m = (m or "").strip().lower().replace("-", ":")
    if not _MAC.match(m):
        return ""
    return ":".join(p.zfill(2) for p in m.split(":"))


def _run(cmd: list[str]) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=6).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def local_interfaces() -> list[dict]:
    """The machine ITCenteral runs on: [{name, mac, ips}]. A host never appears in its own ARP table, so
    discovery uses this to give the server's own address a MAC."""
    out: list[dict] = []
    sysname = platform.system()
    if sysname == "Linux":
        net = Path("/sys/class/net")
        ips: dict[str, list[str]] = {}
        for m in re.finditer(r"^\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+)", _run(["ip", "-o", "-4", "addr"]), re.M):
            ips.setdefault(m[1], []).append(m[2])
        if net.exists():
            for d in sorted(net.iterdir()):
                try:
                    mac = norm_mac((d / "address").read_text().strip())
                except OSError:
                    continue
                if mac and mac != "00:00:00:00:00:00":
                    out.append({"name": d.name, "mac": mac, "ips": ips.get(d.name, [])})
        if out and not any(i["ips"] for i in out):  # no iproute2: attribute the primary address to the first real NIC
            primary = primary_ip()
            real = [i for i in out if not i["name"].startswith(("lo", "ifb", "veth", "docker", "br-"))] or out
            if primary:
                real[0]["ips"].append(primary)
    elif sysname == "Darwin":
        cur = None
        for line in _run(["ifconfig"]).splitlines():
            if line and not line[0].isspace():
                cur = {"name": line.split(":")[0], "mac": "", "ips": []}
                out.append(cur)
            elif cur is not None:
                m = re.match(r"\s+ether\s+(\S+)", line)
                if m:
                    cur["mac"] = norm_mac(m[1])
                m = re.match(r"\s+inet\s+(\d+\.\d+\.\d+\.\d+)", line)
                if m:
                    cur["ips"].append(m[1])
        out = [i for i in out if i["mac"]]
    elif sysname == "Windows":
        cur = None
        for line in _run(["ipconfig", "/all"]).splitlines():
            if line and not line[0].isspace() and line.rstrip().endswith(":"):
                cur = {"name": line.strip().rstrip(":"), "mac": "", "ips": []}
                out.append(cur)
            elif cur is not None:
                m = re.search(r":\s*([0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5})\s*$", line)
                if m and "Physical" in line:
                    cur["mac"] = norm_mac(m[1])
                m = re.search(r"IPv4.*?:\s*(\d+\.\d+\.\d+\.\d+)", line)
                if m:
                    cur["ips"].append(m[1])
        out = [i for i in out if i["mac"]]
    return out


def primary_ip() -> str:
    """Address of the interface used for outbound traffic (no packets are sent for a UDP connect)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))
            return s.getsockname()[0]
    except OSError:
        return ""


def local_ip_macs() -> dict[str, str]:
    return {ip: i["mac"] for i in local_interfaces() for ip in i["ips"]}


def own_hostname() -> str:
    return short_name(socket.gethostname())
