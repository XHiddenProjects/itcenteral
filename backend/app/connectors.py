"""Agentless transports: SSH (Linux/macOS) and WinRM (Windows). Nothing is installed on targets."""
import base64
import hashlib
import io
import logging
import shlex
import hmac
import socket
import time
from dataclasses import dataclass

import paramiko

from . import wake, db, network, security
from .errors import PublicError

logger = logging.getLogger("itcenteral.connectors")


class ConnectError(PublicError):
    pass


def _why(e: BaseException) -> str:
    """Non-sensitive reason for a transport failure; the full error goes to the server log only."""
    if isinstance(e, paramiko.ssh_exception.NoValidConnectionsError):
        return "connection refused or host unreachable"
    if isinstance(e, paramiko.SSHException):
        return "SSH protocol error (is the target running an SSH server?)"
    try:
        import requests
        if isinstance(e, requests.exceptions.SSLError):
            return "the device's TLS certificate is not trusted (it is self-signed or from an unknown authority). Run the enrolment command on the device again, or install the device's certificate authority on this server"
        if isinstance(e, (requests.exceptions.ConnectTimeout, requests.exceptions.ReadTimeout)):
            return "connection timed out"
        if isinstance(e, requests.exceptions.ConnectionError):
            return "could not connect (check address, port and firewall)"
    except ImportError:
        pass
    return network.safe_error(e)


@dataclass
class Result:
    rc: int
    out: str
    err: str = ""

    @property
    def ok(self) -> bool:
        return self.rc == 0


class _TofuPolicy(paramiko.MissingHostKeyPolicy):
    """Trust-on-first-use: pin the fingerprint on first connect, refuse if it ever changes."""

    def __init__(self, device: dict):
        self.device = device

    def missing_host_key(self, client, hostname, key):
        fp = "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
        pinned = self.device.get("host_key")
        if not pinned:
            db.update("devices", self.device["id"], host_key=fp)
            self.device["host_key"] = fp
        elif pinned != fp:
            raise ConnectError(f"Host key mismatch for {hostname}: expected {pinned}, got {fp}. "
                               "Possible impersonation - clear the pinned key on the device if the change is expected.")


class SSHConnector:
    def __init__(self, device: dict, cred: dict | None):
        if not cred:
            raise ConnectError("No credential assigned to this device")
        self.device, self.cred = device, cred
        self.client = paramiko.SSHClient()
        self.client.set_missing_host_key_policy(_TofuPolicy(device))
        kw = dict(hostname=device["address"], port=device.get("port") or 22, username=cred["username"],
                  timeout=10, banner_timeout=15, auth_timeout=15, allow_agent=False, look_for_keys=False)
        if cred["kind"] == "ssh_key":
            pkey = None
            for cls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
                try:
                    pkey = cls.from_private_key(io.StringIO(cred["private_key"]), password=cred.get("passphrase") or None)
                    break
                except Exception:
                    continue
            if pkey is None:
                raise ConnectError("Could not load SSH private key")
            kw["pkey"] = pkey
        else:
            kw["password"] = cred.get("password", "")
        if not wake.ensure_awake(device, [device.get("port") or 22]):
            raise ConnectError("SSH connection failed: the device did not answer on port " + str(device.get("port") or 22)
                               + (" (it may be asleep or off; Wake-on-LAN was tried)" if wake.enabled() and wake.mac_for(device) else " (it may be asleep or off)"))
        for attempt in (1, 2, 3):  # a busy host, Wi-Fi hiccup or a slow banner often succeeds on the second try
            try:
                self.client.connect(**kw)
                break
            except ConnectError:
                raise
            except paramiko.AuthenticationException:
                raise ConnectError("SSH authentication failed")
            except (socket.error, paramiko.SSHException) as e:
                logger.warning("SSH connect to %s failed (attempt %d): %r", device["address"], attempt, e)
                if attempt == 3 or isinstance(e, paramiko.BadHostKeyException):
                    raise ConnectError("SSH connection failed: " + _why(e))
                time.sleep(1.5 * attempt)
        self.is_root = cred["username"] == "root"

    def run(self, cmd: str, timeout: int = 60, sudo: bool = False) -> Result:
        stdin_data = None
        if sudo and not self.is_root and self.device.get("use_sudo", 1):
            inner = shlex.quote(cmd)
            # Hosts without sudo installed (minimal containers, BSD-style systems) run the command unprivileged instead of failing with 127.
            plain = f"sh -c {inner} </dev/null"
            if self.cred.get("sudo_password") or self.cred.get("password"):
                cmd = f"if command -v sudo >/dev/null 2>&1; then sudo -S -p '' sh -c {inner}; else {plain}; fi"
                stdin_data = (self.cred.get("sudo_password") or self.cred.get("password")) + "\n"
            else:
                cmd = f"if command -v sudo >/dev/null 2>&1; then sudo -n sh -c {inner}; else {plain}; fi"
        try:
            i, o, e = self.client.exec_command(cmd, timeout=timeout)
            if stdin_data:
                i.write(stdin_data)
                i.flush()
            i.channel.shutdown_write()
            out = o.read().decode("utf-8", "replace")
            err = e.read().decode("utf-8", "replace")
            return Result(o.channel.recv_exit_status(), out, err)
        except (socket.timeout, paramiko.SSHException) as ex:
            logger.warning("SSH command on %s failed: %r", self.device["address"], ex)
            return Result(124, "", "Command failed or timed out")

    def put(self, local, remote: str) -> None:
        """Copy a file to the device over SFTP (mode 0600; the install command runs it with sudo)."""
        try:
            sftp = self.client.open_sftp()
            try:
                sftp.put(str(local), remote)
                sftp.chmod(remote, 0o600)
            finally:
                sftp.close()
        except (OSError, paramiko.SSHException) as e:
            logger.warning("SFTP upload to %s failed: %r", self.device["address"], e)
            raise ConnectError("Could not copy the file to the device over SFTP: " + _why(e) + ". Check that the SSH server allows the sftp subsystem and /tmp has free space.")

    def close(self) -> None:
        self.client.close()


def _pin_winrm_cert(device: dict, host: str, port: int) -> None:
    """Trust-on-first-use for WinRM over HTTPS, like SSH host keys: the certificate the device presents is pinned by its SHA-256
    fingerprint, so self-signed certificates just work and a later swap is still caught. A changed certificate is accepted
    automatically only when it now chains to a CA this server trusts; otherwise the device must be re-enrolled or re-trusted."""
    try:
        der = network.fetch_peer_cert(host, port)
    except Exception as e:  # noqa: BLE001 - unreachable port, timeout, TLS < 1.2 ...
        logger.warning("WinRM TLS probe of %s:%s failed: %r", host, port, e)
        raise ConnectError("WinRM connection failed: " + _why(e))
    fp = hashlib.sha256(der).hexdigest()
    pinned = (device.get("tls_pin") or "").lower()
    if pinned and hmac.compare_digest(pinned, fp):
        return
    if pinned and not network.chains_to_trusted_ca(host, port):
        raise ConnectError("The device's TLS certificate changed since it was first trusted. If you replaced it on purpose, open the device "
                           "and choose 'Trust new certificate', or run the enrolment command on the device again (it refreshes the certificate and this server's copy).")
    device["tls_pin"] = fp
    if device.get("id"):
        db.update("devices", device["id"], tls_pin=fp)
        db.audit("system", "tls_pin" if not pinned else "tls_repin", device.get("name") or str(device["id"]), fp[:16], host)


def clean_clixml(text: str) -> str:
    """PowerShell over WinRM returns errors as CLIXML ('#< CLIXML <Objs ...'). Turn that into the plain message."""
    import re
    if "#< CLIXML" not in text and "<Objs" not in text:
        return text
    parts = re.findall(r'<S S="(?:Error|error)">(.*?)</S>', text, re.S)
    if not parts:
        return re.sub(r"<[^>]+>", "", text).strip() or text
    import html
    msg = html.unescape("".join(parts))
    msg = re.sub(r"_x([0-9A-Fa-f]{4})_", lambda m: chr(int(m.group(1), 16)), msg)
    return msg.replace("\r", "").strip() + "\n"


class WinRMConnector:
    CHUNK = 1500          # characters of base64 per upload command: PowerShell's command line is limited to ~8000 characters
    DIRECT_MAX = 2400     # scripts up to this size go in one request

    def __init__(self, device: dict, cred: dict | None):
        import winrm
        if not cred:
            raise ConnectError("No credential assigned to this device")
        self.device = device  # used in log messages when a request fails
        addr = device["address"]
        https = device["protocol"] == "winrm-https"
        want = device.get("port") or (5986 if https else 5985)
        ports = [want] + [p for p in (5986, 5985) if p != want]
        # wake the computer if it is asleep, then see which management port is actually open (a Windows machine often has only 5985
        # until it is enrolled, and a closed/filtered 5986 is what made every request "time out")
        if not wake.ensure_awake(device, ports):
            raise ConnectError("WinRM connection failed: the device did not answer on port " + " or ".join(str(x) for x in ports)
                               + (" (it may be asleep or off; Wake-on-LAN was tried)" if wake.enabled() and wake.mac_for(device) else
                                  " (it may be asleep or off, or a firewall blocks it; run the enrolment command on the device)"))
        open_ports = network._open_ports(addr, ports, 2.0)
        if want not in open_ports and open_ports:
            want = open_ports[0]
            https = want == 5986 or (want != 5985 and https)
            logger.info("WinRM on %s: using port %s instead", addr, want)
            if device.get("id"):
                try:
                    db.update("devices", device["id"], protocol="winrm-https" if https else "winrm", port=None if want in (5985, 5986) else want)
                except Exception:  # noqa: BLE001
                    pass
        scheme = "https" if https else "http"
        transport = cred.get("transport", "ntlm")
        kw = {"transport": transport, "operation_timeout_sec": 60, "read_timeout_sec": 90}
        if scheme == "https":
            if not device.get("allow_insecure_tls"):
                _pin_winrm_cert(device, addr, want)  # raises when the certificate is not the pinned one
            kw["server_cert_validation"] = "ignore"  # identity was just checked against the pinned fingerprint (or the option is on)
        self.sess = winrm.Session(f"{scheme}://{addr}:{want}/wsman", auth=(cred["username"], cred["password"]), **kw)

    def _set_timeout(self, timeout: int) -> None:
        """Long jobs (updates, installs) need the WinRM operation and HTTP read timeouts raised, not just our own wait."""
        try:
            proto = self.sess.protocol
            proto.operation_timeout_sec = max(30, int(timeout))
            proto.read_timeout_sec = max(60, int(timeout) + 30)
            proto.transport.read_timeout_sec = proto.read_timeout_sec
        except Exception:  # noqa: BLE001 - attribute names differ between pywinrm versions; the defaults still work
            pass

    def _ps(self, script: str):
        import winrm.exceptions as wx
        for attempt in (1, 2):
            try:
                return self.sess.run_ps(script)
            except wx.InvalidCredentialsError:
                raise ConnectError("WinRM authentication failed")
            except Exception as e:
                logger.warning("WinRM request to %s failed (attempt %d): %r", self.device["address"], attempt, e)
                import requests  # retry only when the connection was never made (a read timeout may mean the script already ran)
                transient = isinstance(e, (requests.exceptions.ConnectTimeout, requests.exceptions.ConnectionError)) and not isinstance(e, requests.exceptions.SSLError)
                if attempt == 2 or not transient:
                    raise ConnectError("WinRM connection failed: " + _why(e))
                time.sleep(2)

    def run(self, script: str, timeout: int = 120, sudo: bool = False) -> Result:
        self._set_timeout(timeout)
        if len(script) > self.DIRECT_MAX:
            return self._run_long(script)
        r = self._ps(script)
        return Result(r.status_code, r.std_out.decode("utf-8", "replace"), clean_clixml(r.std_err.decode("utf-8", "replace")))

    def _run_long(self, script: str) -> Result:
        """A script too big for one command line: upload it in small pieces to a temp file, run it from there, delete it."""
        import secrets
        tag = secrets.token_hex(6)
        path = "$env:TEMP\\itc-" + tag
        b64 = base64.b64encode(script.encode("utf-8")).decode()
        self._ps(f"Remove-Item \"{path}.b64\" -Force -ErrorAction SilentlyContinue")
        for i in range(0, len(b64), self.CHUNK):
            r = self._ps(f"[IO.File]::AppendAllText(\"{path}.b64\", '{b64[i:i + self.CHUNK]}')")
            if r.status_code != 0:
                raise ConnectError("Could not upload the script to the device: " + r.std_err.decode("utf-8", "replace")[:200])
        runner = (f"$f = \"{path}.b64\"; try {{ $s = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([IO.File]::ReadAllText($f))) }} "
                  f"finally {{ Remove-Item $f -Force -ErrorAction SilentlyContinue }}; & ([scriptblock]::Create($s))")
        r = self._ps(runner)
        return Result(r.status_code, r.std_out.decode("utf-8", "replace"), clean_clixml(r.std_err.decode("utf-8", "replace")))

    def close(self) -> None:
        pass


def connect(device: dict):
    cred = security.get_credential(device.get("credential_id"))
    if device["os_family"] == "windows":
        if not device["protocol"].startswith("winrm"):
            raise ConnectError("Windows devices must use winrm or winrm-https")
        return WinRMConnector(device, cred)
    return SSHConnector(device, cred)


PRIV_PROBE = {
    "windows": "$p=[Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent(); "
               "if($p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){'admin'}else{'standard'}",
    "linux": "if [ \"$(id -u)\" = 0 ]; then echo admin; elif command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then echo admin-sudo; else echo standard; fi",
}
PRIV_PROBE["macos"] = PRIV_PROBE["linux"]


def test(device: dict) -> dict:
    """Connect, read the host name and report what the saved account can do (administrator/root, sudo, or standard)."""
    c = connect(device)
    try:
        r = c.run("$env:COMPUTERNAME" if device["os_family"] == "windows" else "hostname", timeout=20)
        if not r.ok:
            raise ConnectError(r.err.strip() or "Command failed")
        out = {"ok": True, "hostname": r.out.strip(), "privilege": "unknown"}
        try:
            p = c.run(PRIV_PROBE.get(device["os_family"], PRIV_PROBE["linux"]), timeout=20)
            level = (p.out or "").strip().splitlines()[-1:] or ["unknown"]
            out["privilege"] = level[0] if level[0] in ("admin", "admin-sudo", "standard") else "unknown"
        except Exception:  # noqa: BLE001 - the probe is informational only
            pass
        out["privilege_note"] = {
            "admin": "This account has administrator/root rights, so every action works.",
            "admin-sudo": "This account can use sudo without a prompt, so every action works.",
            "standard": "This account is a standard user: read-only actions work, but restarting services, installing updates, rebooting and deployment will fail. Use an administrator/root (or sudo) account for those devices.",
        }.get(out["privilege"], "")
        return out
    finally:
        c.close()
