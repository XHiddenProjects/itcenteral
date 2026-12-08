"""Network discovery, SNMP v1/v2c probing, TLS certificate checks and uptime monitors (no agents, no root)."""
import concurrent.futures as cf
import datetime as dt
import ipaddress
import platform
import re
import socket
import ssl
import subprocess
import time

import requests
from cryptography import x509

from . import names
from .config import ALLOW_PUBLIC_SCAN
from .errors import PublicError, UserError

PROBE_PORTS = [22, 80, 135, 139, 443, 445, 548, 3389, 5985, 5986, 8080, 21, 23, 53, 631, 7680, 9100, 62078]
MAX_HOSTS = 4096
HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.\-]{0,253}[A-Za-z0-9])?$")


# --------------------------------------------------------------------------- discovery
def parse_scope(cidr: str) -> list[str]:
    try:
        net = ipaddress.ip_network(cidr.strip(), strict=False)
    except ValueError:
        raise UserError("Invalid CIDR, e.g. 192.168.1.0/24")
    if net.version != 4:
        raise UserError("Only IPv4 scopes are supported")
    if net.num_addresses > MAX_HOSTS:
        raise UserError(f"Scope too large (max {MAX_HOSTS} addresses, i.e. /20)")
    if not ALLOW_PUBLIC_SCAN and not (net.is_private or net.is_link_local):
        raise UserError("Public ranges are blocked. Set ITCENTERAL_ALLOW_PUBLIC_SCAN=1 only for networks you own.")
    return [str(h) for h in (net.hosts() if net.num_addresses > 2 else net)]


def _open_ports(ip: str, ports: list[int], timeout: float) -> list[int]:
    """TCP connect to every port at once (non-blocking + select), so a host that silently drops packets costs one timeout, not
    one per port. A port that refuses the connection still proves the host is up, so it is reported as `alive` by the caller."""
    import select
    socks: dict[int, socket.socket] = {}
    found: list[int] = []
    for p in ports:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setblocking(False)
        try:
            err = s.connect_ex((ip, p))
        except OSError:
            s.close()
            continue
        if err == 0:
            found.append(p)
            s.close()
        else:
            socks[s.fileno()] = (p, s)
    deadline = time.time() + timeout
    while socks and time.time() < deadline:
        try:
            _, w, _ = select.select([], [x[1] for x in socks.values()], [], max(0.0, deadline - time.time()))
        except (OSError, ValueError):
            break
        for sk in w:
            p, _s = socks.pop(sk.fileno())
            try:
                if sk.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0:
                    found.append(p)
            finally:
                sk.close()
    for _p, sk in socks.values():
        sk.close()
    return sorted(found)


def ping(ip: str, timeout: float = 1.0) -> bool:
    """One ICMP echo through the system ping (no raw sockets needed). False when ping is missing or the host stays silent."""
    try:
        sysn = platform.system()
        cmd = (["ping", "-n", "1", "-w", str(int(timeout * 1000)), ip] if sysn == "Windows" else
               ["ping", "-c", "1", "-W", str(max(1, int(round(timeout)))), ip] if sysn != "Darwin" else ["ping", "-c", "1", "-W", str(int(timeout * 1000)), ip])
        return subprocess.run(cmd, capture_output=True, timeout=timeout + 3).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def neighbors() -> dict[str, str]:
    """IP -> MAC from the local ARP/neighbour table (same L2 segment only)."""
    out = {}
    try:
        if platform.system() == "Linux":
            try:
                txt = subprocess.run(["ip", "neigh", "show"], capture_output=True, text=True, timeout=5).stdout
            except OSError:
                txt = ""
            for m in re.finditer(r"^(\d+\.\d+\.\d+\.\d+) .*?lladdr ([0-9a-f:]{17})", txt, re.M | re.I):
                out[m[1]] = m[2].lower()
            try:  # fallback when iproute2 is missing
                for m in re.finditer(r"^(\d+\.\d+\.\d+\.\d+)\s+\S+\s+\S+\s+([0-9a-f:]{17})", open("/proc/net/arp").read(), re.M | re.I):
                    if m[2] != "00:00:00:00:00:00":
                        out.setdefault(m[1], m[2].lower())
            except OSError:
                pass
        else:
            txt = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=5).stdout
            for m in re.finditer(r"\((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-f:\-]{11,17})", txt, re.I):
                out[m[1]] = m[2].lower().replace("-", ":")
            for m in re.finditer(r"^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f\-]{17})", txt, re.M | re.I):
                out[m[1]] = m[2].lower().replace("-", ":")
    except Exception:
        pass
    return out


def guess_os(ports: list[int]) -> str:
    s = set(ports)
    if s & {135, 3389, 5985, 5986} or (445 in s and 22 not in s):
        return "Windows"
    if 548 in s:
        return "macOS"
    if 22 in s:
        return "Linux/Unix"
    return "Unknown" if not s else "Network device"


def discover(cidr: str, timeout: float = 0.8, workers: int = 128, progress=None) -> list[dict]:
    """Find hosts in a range. A host counts when it has an open TCP port, answers a ping, or is in this computer's ARP table after
    the sweep (devices behind a firewall that drops every probe still answer ARP on the same network segment)."""
    hosts = parse_scope(cidr)
    results: dict[str, dict] = {}
    silent: list[str] = []

    def name_of(ip):
        try:
            return names.short_name(socket.gethostbyaddr(ip)[0])  # just the computer name, never the domain
        except OSError:
            return ""

    def probe(ip):
        ports = _open_ports(ip, PROBE_PORTS, timeout)
        if not ports:
            ports = _open_ports(ip, PROBE_PORTS[:9], timeout * 2)  # one slower retry for busy or Wi-Fi hosts
        if not ports:
            return ip, None
        return ip, {"address": ip, "hostname": name_of(ip), "ports": ports, "os_guess": guess_os(ports)}

    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        for n, (ip, r) in enumerate(ex.map(probe, hosts), 1):
            if r:
                results[ip] = r
            else:
                silent.append(ip)
            if progress and n % 256 == 0:
                progress(f"Scanned {n}/{len(hosts)} addresses, {len(results)} live")
    macs = neighbors()
    macs.update(names.local_ip_macs())  # a host is never in its own ARP table
    inscope = set(silent)
    for ip in [i for i in silent if i in macs]:        # answered ARP but no TCP port: firewalled computer
        results[ip] = {"address": ip, "hostname": name_of(ip), "ports": [], "os_guess": "Unknown", "via": "arp"}
        inscope.discard(ip)
    if inscope and len(inscope) <= 1024:               # last resort for routed ranges (no ARP): ICMP
        with cf.ThreadPoolExecutor(max_workers=min(64, workers)) as ex:
            for ip, up in zip(sorted(inscope), ex.map(lambda i: ping(i, 1.0), sorted(inscope))):
                if up:
                    results[ip] = {"address": ip, "hostname": name_of(ip), "ports": [], "os_guess": "Unknown", "via": "ping"}
    out = sorted(results.values(), key=lambda r: tuple(int(x) for x in r["address"].split(".")))
    for r in out:
        r["mac"] = macs.get(r["address"], "")
    return out


# --------------------------------------------------------------------------- SNMP v1/v2c (minimal BER)
def _len(n: int) -> bytes:
    if n < 128:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + _len(len(val)) + val


def _int(n: int) -> bytes:
    return _tlv(2, n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big", signed=True))


def _oid(s: str) -> bytes:
    parts = [int(x) for x in s.split(".")]
    body = bytes([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        enc = [p & 0x7F]
        p >>= 7
        while p:
            enc.append(0x80 | (p & 0x7F))
            p >>= 7
        body += bytes(reversed(enc))
    return _tlv(6, body)


def snmp_build_get(community: str, oids: list[str], req_id: int, version: int = 1) -> bytes:
    vbs = b"".join(_tlv(0x30, _oid(o) + _tlv(5, b"")) for o in oids)
    pdu = _tlv(0xA0, _int(req_id) + _int(0) + _int(0) + _tlv(0x30, vbs))
    return _tlv(0x30, _int(version) + _tlv(4, community.encode()) + pdu)


def _read(buf: bytes, i: int):
    tag, ln = buf[i], buf[i + 1]
    i += 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(buf[i:i + n], "big")
        i += n
    return tag, buf[i:i + ln], i + ln


def _dec_oid(b: bytes) -> str:
    out = [str(b[0] // 40), str(b[0] % 40)]
    v = 0
    for x in b[1:]:
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80:
            out.append(str(v))
            v = 0
    return ".".join(out)


def snmp_parse(data: bytes) -> dict[str, str]:
    _, msg, _ = _read(data, 0)
    _, _, i = _read(msg, 0)  # version
    _, _, i = _read(msg, i)  # community
    _, pdu, _ = _read(msg, i)
    _, _, j = _read(pdu, 0)  # request id
    _, err, j = _read(pdu, j)
    if int.from_bytes(err, "big"):
        raise UserError(f"SNMP error status {int.from_bytes(err, 'big')}")
    _, _, j = _read(pdu, j)  # error index
    _, vbs, _ = _read(pdu, j)
    out, k = {}, 0
    while k < len(vbs):
        _, vb, k = _read(vbs, k)
        _, ob, m = _read(vb, 0)
        t, val, _ = _read(vb, m)
        if t == 4:
            v = val.decode("utf-8", "replace")
        elif t in (2, 0x41, 0x42, 0x43, 0x46):
            v = str(int.from_bytes(val, "big", signed=(t == 2)))
        elif t == 6:
            v = _dec_oid(val)
        else:
            v = ""  # noSuchObject / endOfMibView etc.
        out[_dec_oid(ob)] = v
    return out


SNMP_OIDS = {"sysDescr": "1.3.6.1.2.1.1.1.0", "sysUptime": "1.3.6.1.2.1.1.3.0",
             "sysName": "1.3.6.1.2.1.1.5.0", "sysLocation": "1.3.6.1.2.1.1.6.0"}


def snmp_get(host: str, community: str = "public", timeout: float = 2.0, version: int = 1) -> dict:
    pkt = snmp_build_get(community, list(SNMP_OIDS.values()), int(time.time()) & 0x7FFFFFFF, version)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(pkt, (host, 161))
        data, _ = s.recvfrom(65535)
    raw = snmp_parse(data)
    res = {name: raw.get(oid, "") for name, oid in SNMP_OIDS.items()}
    if res["sysUptime"].isdigit():
        res["sysUptime"] = str(int(res["sysUptime"]) // 100)  # seconds
    return res


# --------------------------------------------------------------------------- errors
def safe_error(e: BaseException) -> str:
    """Short, non-sensitive description of a network failure suitable for API responses."""
    if isinstance(e, socket.gaierror):
        return "Host name could not be resolved"
    if isinstance(e, (socket.timeout, TimeoutError)):
        return "Connection timed out"
    if isinstance(e, ConnectionRefusedError):
        return "Connection refused"
    if isinstance(e, ssl.SSLError):
        return "TLS handshake failed (the server may only support TLS older than 1.2, or is not a TLS service)"
    if isinstance(e, OSError):
        return "Network error while contacting the host"
    return "Unexpected error"


# --------------------------------------------------------------------------- TLS
# OpenSSL X509_V_ERR_* codes -> fixed, user-facing text (the exception's own message is never returned).
CERT_PROBLEMS = {
    10: "certificate has expired", 9: "certificate is not yet valid", 18: "self-signed certificate",
    19: "self-signed certificate in chain", 20: "unable to find the issuing certificate (untrusted CA)",
    21: "unable to verify the certificate chain", 62: "certificate does not match the host name",
    64: "certificate does not match the host name", 7: "certificate signature failure",
}

def _check_host(host: str) -> str:
    host = host.strip()
    if not HOST_RE.match(host):
        raise UserError("Invalid host")
    return host


def tls_check(host: str, port: int = 443, timeout: float = 6.0) -> dict:
    host = _check_host(host)
    # Inspection handshake: certificate validation is deliberately off so expired / self-signed / untrusted
    # certificates can still be read and reported. Protocol versions below TLS 1.2 are never negotiated.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout) as s, ctx.wrap_socket(s, server_hostname=host) as t:
        der, proto, cipher = t.getpeercert(True), t.version(), (t.cipher() or ("",))[0]
    cert = x509.load_der_x509_certificate(der)
    after = cert.not_valid_after_utc if hasattr(cert, "not_valid_after_utc") else cert.not_valid_after.replace(tzinfo=dt.timezone.utc)
    before = cert.not_valid_before_utc if hasattr(cert, "not_valid_before_utc") else cert.not_valid_before.replace(tzinfo=dt.timezone.utc)
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        san = []
    days = (after - dt.datetime.now(dt.timezone.utc)).days
    trusted, trust_err = True, ""
    try:  # second handshake with real verification
        c2 = ssl.create_default_context()
        c2.minimum_version = ssl.TLSVersion.TLSv1_2
        with socket.create_connection((host, port), timeout) as s, c2.wrap_socket(s, server_hostname=host):
            pass
    except ssl.SSLCertVerificationError as e:
        trusted, trust_err = False, CERT_PROBLEMS.get(e.verify_code, "certificate could not be verified")
    except ssl.SSLError:
        trusted, trust_err = False, "TLS handshake failed during verification"
    warnings = []
    if days < 0:
        warnings.append("Certificate expired")
    elif days < 30:
        warnings.append(f"Expires in {days} days")
    if not trusted:
        warnings.append(f"Not trusted: {trust_err}")
    return {"host": host, "port": port, "subject": cert.subject.rfc4514_string(), "issuer": cert.issuer.rfc4514_string(),
            "san": san[:20], "not_before": before.isoformat(), "not_after": after.isoformat(), "days_left": days,
            "protocol": proto, "cipher": cipher, "trusted": trusted, "warnings": warnings}


def fetch_peer_cert(host: str, port: int, timeout: float = 8.0) -> bytes:
    """The DER certificate a TLS server presents (no validation: used for fingerprint pinning and trust decisions)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout) as s, ctx.wrap_socket(s, server_hostname=host) as t:
        return t.getpeercert(True)


def chains_to_trusted_ca(host: str, port: int, timeout: float = 8.0) -> bool:
    """True when the server certificate verifies against this computer's CA store (hostname is not required to match)."""
    try:
        c = ssl.create_default_context()
        c.minimum_version = ssl.TLSVersion.TLSv1_2
        c.check_hostname = False
        with socket.create_connection((host, port), timeout) as s, c.wrap_socket(s, server_hostname=host):
            return True
    except (ssl.SSLError, OSError):
        return False


# --------------------------------------------------------------------------- monitors
def check_monitor(kind: str, target: str, port: int | None = None) -> tuple[str, float | None, str]:
    t0 = time.time()
    try:
        if kind == "ping":
            host = _check_host(target)
            sysn = platform.system()
            cmd = (["ping", "-n", "1", "-w", "2000", host] if sysn == "Windows" else
                   ["ping", "-c", "1", "-W", "1000" if sysn == "Darwin" else "2", host])
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=6)
            return ("up" if r.returncode == 0 else "down"), round((time.time() - t0) * 1000, 1), ""
        if kind == "tcp":
            host = _check_host(target)
            with socket.create_connection((host, int(port or 80)), timeout=4):
                pass
            return "up", round((time.time() - t0) * 1000, 1), ""
        if kind == "http":
            if not re.match(r"^https?://", target):
                raise UserError("URL must start with http:// or https://")
            r = requests.get(target, timeout=8, allow_redirects=True)
            ok = r.status_code < 400
            return ("up" if ok else "down"), round((time.time() - t0) * 1000, 1), f"HTTP {r.status_code}"
        if kind == "tls":
            res = tls_check(target, int(port or 443))
            bad = res["days_left"] < 14 or not res["trusted"]
            return ("down" if bad else "up"), round((time.time() - t0) * 1000, 1), f"{res['days_left']} days left"
    except Exception as e:
        return "down", None, (str(e) if isinstance(e, PublicError) else safe_error(e))[:200]
    return "unknown", None, "Unsupported monitor type"
