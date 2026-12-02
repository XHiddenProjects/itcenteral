"""Agentless transports: SSH (Linux/macOS) and WinRM (Windows). Nothing is installed on targets."""
import base64
import hashlib
import io
import shlex
import socket
from dataclasses import dataclass

import paramiko

from . import db, security


class ConnectError(Exception):
    pass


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
        try:
            self.client.connect(**kw)
        except ConnectError:
            raise
        except paramiko.AuthenticationException:
            raise ConnectError("SSH authentication failed")
        except (socket.error, paramiko.SSHException) as e:
            raise ConnectError(f"SSH connection failed: {e}")
        self.is_root = cred["username"] == "root"

    def run(self, cmd: str, timeout: int = 60, sudo: bool = False) -> Result:
        stdin_data = None
        if sudo and not self.is_root and self.device.get("use_sudo", 1):
            if self.cred.get("sudo_password") or self.cred.get("password"):
                cmd = f"sudo -S -p '' sh -c {shlex.quote(cmd)}"
                stdin_data = (self.cred.get("sudo_password") or self.cred.get("password")) + "\n"
            else:
                cmd = f"sudo -n sh -c {shlex.quote(cmd)}"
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
            return Result(124, "", f"Command failed or timed out: {ex}")

    def close(self) -> None:
        self.client.close()


class WinRMConnector:
    def __init__(self, device: dict, cred: dict | None):
        import winrm
        if not cred:
            raise ConnectError("No credential assigned to this device")
        port = device.get("port") or (5986 if device["protocol"] == "winrm-https" else 5985)
        scheme = "https" if device["protocol"] == "winrm-https" else "http"
        transport = cred.get("transport", "ntlm")
        kw = {"transport": transport, "operation_timeout_sec": 60, "read_timeout_sec": 90}
        if scheme == "https":
            kw["server_cert_validation"] = "ignore" if device.get("allow_insecure_tls") else "validate"
        self.sess = winrm.Session(f"{scheme}://{device['address']}:{port}/wsman",
                                  auth=(cred["username"], cred["password"]), **kw)

    def run(self, script: str, timeout: int = 120, sudo: bool = False) -> Result:
        import winrm.exceptions as wx
        try:
            r = self.sess.run_ps(script)
            return Result(r.status_code, r.std_out.decode("utf-8", "replace"), r.std_err.decode("utf-8", "replace"))
        except wx.InvalidCredentialsError:
            raise ConnectError("WinRM authentication failed")
        except Exception as e:
            raise ConnectError(f"WinRM connection failed: {e}")

    def close(self) -> None:
        pass


def connect(device: dict):
    cred = security.get_credential(device.get("credential_id"))
    if device["os_family"] == "windows":
        if not device["protocol"].startswith("winrm"):
            raise ConnectError("Windows devices must use winrm or winrm-https")
        return WinRMConnector(device, cred)
    return SSHConnector(device, cred)


def test(device: dict) -> dict:
    c = connect(device)
    try:
        r = c.run("$env:COMPUTERNAME" if device["os_family"] == "windows" else "hostname", timeout=20)
        if not r.ok:
            raise ConnectError(r.err.strip() or "Command failed")
        return {"ok": True, "hostname": r.out.strip()}
    finally:
        c.close()
