"""Wake a sleeping computer before connecting to it (Wake-on-LAN magic packet), then wait until its management port answers.

Works when the computer is asleep or off but its network card is armed for it (the Windows enrolment command enables
'Wake on magic packet') and the server is on the same network segment as the device (or a directed-broadcast route exists).
Modern Standby laptops and Wi-Fi-only machines usually cannot be woken this way."""
from __future__ import annotations

import ipaddress
import logging
import re
import socket
import time

from . import db, network

logger = logging.getLogger("itcenteral.wake")
MAC_RE = re.compile(r"^[0-9a-f]{2}([:-][0-9a-f]{2}){5}$", re.I)


def enabled() -> bool:
    return bool(db.get_setting("wake_on_lan", True))


def magic_packet(mac: str) -> bytes:
    if not MAC_RE.match(mac or ""):
        raise ValueError("Not a MAC address")
    raw = bytes.fromhex(re.sub(r"[:-]", "", mac))
    return b"\xff" * 6 + raw * 16


def send(mac: str, address: str | None = None) -> int:
    """Send the packet to the limited broadcast, the /24 broadcast of the device and the device itself, on UDP 9 and 7."""
    pkt = magic_packet(mac)
    targets = {"255.255.255.255"}
    if address:
        try:
            targets.add(str(ipaddress.ip_network(address + "/24", strict=False).broadcast_address))
            targets.add(address)
        except ValueError:
            pass
    sent = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        for t in targets:
            for port in (9, 7):
                try:
                    s.sendto(pkt, (t, port))
                    sent += 1
                except OSError:
                    pass
    return sent


def mac_for(device: dict) -> str:
    """Saved MAC, else the discovery table, else the ARP table (and remember it for next time)."""
    mac = (device.get("mac") or "").strip()
    if not mac:
        r = db.one("SELECT mac FROM net_assets WHERE address=?", (device["address"],))
        mac = (r["mac"] if r else "") or ""
    if not mac:
        mac = network.neighbors().get(device["address"], "")
    if mac and device.get("id") and mac != device.get("mac"):
        try:
            db.update("devices", device["id"], mac=mac)
        except Exception:  # noqa: BLE001
            pass
    return mac


def port_up(address: str, ports: list[int], timeout: float = 1.5) -> bool:
    return bool(network._open_ports(address, ports, timeout))


def ensure_awake(device: dict, ports: list[int], wait: float = 75.0) -> bool:
    """True when the device answers on one of `ports` (waking it first if needed and possible)."""
    addr = device["address"]
    if port_up(addr, ports):
        mac_for(device)  # remember the MAC while it is awake: that is when ARP knows it
        return True
    if not enabled():
        return False
    mac = mac_for(device)
    if not MAC_RE.match(mac or ""):
        return False
    logger.info("Waking %s (%s)", device.get("name") or addr, mac)
    end = time.time() + wait
    n = 0
    while time.time() < end:
        if n % 4 == 0:
            send(mac, addr)
        n += 1
        time.sleep(3)
        if port_up(addr, ports, 2.0):
            try:
                db.audit("system", "wake", device.get("name") or addr, mac, addr)
            except Exception:  # noqa: BLE001
                pass
            time.sleep(4)  # let WinRM / sshd finish starting
            return True
    return False
