"""End-to-end agentless test: ITCenteral -> real SSH transport (an in-process paramiko server) -> real shell.

The server executes the commands it receives with `sh -c`, so this exercises the real Linux collector script,
parser, compliance engine, host-key pinning, sudo fallback and management actions.
"""
import os
import shutil
import socket
import subprocess
import sys
import threading
import time

import paramiko
import pytest

USER, PASSWORD = "ops", "pw-123456-test"

# The in-process SSH server runs commands with the local `sh`. On Windows runners that is Git Bash and on macOS it is BSD
# userland, so assertions about GNU/Linux tools (dpkg, lscpu, ps --sort, df -T) only run on Linux.
IS_LINUX = sys.platform.startswith("linux")
linux_only = pytest.mark.skipif(not IS_LINUX, reason="needs a real Linux userland (lscpu, GNU ps/df, /proc)")
posix_sh = pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX sh on PATH")


class _Server(paramiko.ServerInterface):
    def check_auth_password(self, u, p):
        return paramiko.AUTH_SUCCESSFUL if (u, p) == (USER, PASSWORD) else paramiko.AUTH_FAILED

    def get_allowed_auths(self, u):
        return "password"

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_exec_request(self, channel, command):
        threading.Thread(target=_run, args=(channel, command.decode()), daemon=True).start()
        return True


def _run(ch, cmd):
    try:
        r = subprocess.run(["sh", "-c", cmd], capture_output=True, timeout=120, stdin=subprocess.DEVNULL)
        ch.sendall(r.stdout)
        ch.sendall_stderr(r.stderr)
        ch.send_exit_status(r.returncode)
    finally:
        ch.close()


@pytest.fixture(scope="module")
def ssh_server():
    key = paramiko.RSAKey.generate(2048)
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(20)
    port = sock.getsockname()[1]
    stop = threading.Event()

    def accept():
        sock.settimeout(0.5)
        while not stop.is_set():
            try:
                conn, _ = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            t = paramiko.Transport(conn)
            t.add_server_key(key)
            try:
                t.start_server(server=_Server())
            except Exception:
                pass
    threading.Thread(target=accept, daemon=True).start()
    yield port
    stop.set()
    sock.close()


def _wait_task(client, headers, tid, timeout=120):
    t0 = time.time()
    while time.time() - t0 < timeout:
        t = client.get(f"/api/tasks/{tid}", headers=headers).json()
        if t["status"] in ("done", "failed"):
            return t
        time.sleep(0.5)
    raise AssertionError("task timed out")


@pytest.fixture(scope="module")
def device_id(client, admin, ssh_server):
    cid = client.post("/api/credentials", headers=admin, json={"name": "itest", "kind": "ssh_password", "username": USER, "password": PASSWORD}).json()["id"]
    r = client.post("/api/devices", headers=admin, json={"name": "itest-linux", "address": "127.0.0.1", "port": ssh_server,
                                                         "os_family": "linux", "credential_id": cid, "tags": "itest"})
    assert r.status_code == 200, r.text
    return r.json()["id"]


def test_connection_test_pins_host_key(client, admin, device_id):
    r = client.post(f"/api/devices/{device_id}/test", headers=admin)
    assert r.status_code == 200 and r.json()["ok"], r.text
    d = client.get(f"/api/devices/{device_id}", headers=admin).json()
    assert d["host_key"].startswith("SHA256:")


def test_wrong_password_is_reported(client, admin, ssh_server):
    cid = client.post("/api/credentials", headers=admin, json={"name": "badpw", "kind": "ssh_password", "username": USER, "password": "wrong"}).json()["id"]
    resp = client.post("/api/devices", headers=admin, json={"name": "badpw-dev", "address": "localhost", "port": ssh_server, "os_family": "linux", "credential_id": cid})
    assert resp.status_code == 200, resp.text
    did = resp.json()["id"]
    r = client.post(f"/api/devices/{did}/test", headers=admin)
    assert r.status_code == 502 and "authentication failed" in r.json()["detail"].lower()


@posix_sh
def test_inventory_scan_stores_results(client, admin, device_id):
    """Portable: the scan runs end to end over SSH and stores what the host returned."""
    tid = client.post(f"/api/devices/{device_id}/scan", headers=admin, json={"mode": "inventory"}).json()["task_id"]
    t = _wait_task(client, admin, tid)
    assert t["status"] == "done", t["log"]
    d = client.get(f"/api/devices/{device_id}", headers=admin).json()
    assert d["status"] == "online" and d["last_scan"]
    assert d["info"]["os_name"] and d["info"]["os_family"] == "linux"
    assert d["compliance_score"] is not None and len(d["compliance"]) >= 10
    assert isinstance(client.get(f"/api/devices/{device_id}/software", headers=admin).json(), list)


@linux_only
def test_linux_inventory_details(client, admin, device_id):
    d = client.get(f"/api/devices/{device_id}", headers=admin).json()
    assert d["info"]["ram_mb"] > 0 and d["info"]["cores"] > 0
    if shutil.which("dpkg-query") or shutil.which("rpm"):
        assert d["software_count"] > 50                   # real package inventory of this machine
        sw = client.get(f"/api/devices/{device_id}/software", headers=admin).json()
        assert all("name" in x and "version" in x for x in sw)


def test_pinned_host_key_mismatch_is_refused(client, admin, device_id):
    from app import db
    db.run("UPDATE devices SET host_key=? WHERE id=?", ("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", device_id))
    r = client.post(f"/api/devices/{device_id}/test", headers=admin)
    assert r.status_code == 502 and "host key mismatch" in r.json()["detail"].lower()
    assert client.post(f"/api/devices/{device_id}/clear-hostkey", headers=admin).status_code == 200
    assert client.post(f"/api/devices/{device_id}/test", headers=admin).status_code == 200   # re-pins


@linux_only
def test_management_actions_linux(client, admin, device_id):
    r = client.post(f"/api/devices/{device_id}/actions/disk", headers=admin, json={"params": {}})
    assert r.status_code == 200 and r.json()["rc"] == 0 and "Filesystem" in r.json()["output"]
    r = client.post(f"/api/devices/{device_id}/actions/processes", headers=admin, json={"params": {}})
    assert "PID" in r.json()["output"]


def test_action_rbac_and_injection_guards(client, admin, viewer, device_id):
    assert client.post(f"/api/devices/{device_id}/actions/reboot", headers=viewer, json={"params": {}}).status_code == 403
    marker = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pwned.marker")
    r = client.post(f"/api/devices/{device_id}/actions/service_restart", headers=admin, json={"params": {"name": f"x; touch {marker}"}})
    assert r.status_code == 400
    assert not os.path.exists(marker)


@posix_sh
def test_run_script_is_admin_only_and_audited(client, admin, tech, device_id):
    assert client.post(f"/api/devices/{device_id}/script", headers=tech, json={"script": "echo hi"}).status_code == 403
    r = client.post(f"/api/devices/{device_id}/script", headers=admin, json={"script": "echo itcenteral-ok"})
    assert r.json()["output"].strip() == "itcenteral-ok"
    log = client.get("/api/audit?q=run_script&size=50", headers=admin).json()["rows"]
    assert any(a["action"] == "run_script" and "itcenteral-ok" in a["detail"] for a in log)


@posix_sh
def test_vuln_scan_builds_findings_offline(client, admin, device_id, monkeypatch):
    """OSV is mocked (no internet in CI); config/EOL findings come from the real collected data."""
    from app import vulns
    monkeypatch.setattr(vulns, "scan_packages", lambda d: ([], "mocked"))
    tid = client.post(f"/api/devices/{device_id}/scan", headers=admin, json={"mode": "vulns"}).json()["task_id"]
    assert _wait_task(client, admin, tid)["status"] == "done"
    findings = client.get(f"/api/devices/{device_id}/findings", headers=admin).json()
    assert any(f["kind"] == "config" for f in findings)        # failed compliance checks surface as findings


@posix_sh
def test_deployment_runs_over_ssh(client, admin, device_id):
    pid = client.post("/api/packages", headers=admin, json={"name": "echo-pkg", "defs": {"linux": {"type": "script", "script": "echo deploying; exit 0"}}}).json()["id"]
    did = client.post("/api/deployments", headers=admin, json={"package_id": pid, "action": "install", "device_ids": [device_id]}).json()["id"]
    for _ in range(60):
        d = client.get(f"/api/deployments/{did}", headers=admin).json()
        if d["status"] != "running":
            break
        time.sleep(0.5)
    assert d["status"] == "success", d
    assert "deploying" in d["runs"][0]["output"]


@pytest.mark.skipif(sys.platform == "win32" or shutil.which("sh") is None, reason="needs symlinks and a POSIX sh")
def test_commands_run_unprivileged_when_sudo_is_not_installed(client, admin, device_id, monkeypatch, tmp_path):
    """Regression: a managed host without sudo used to fail every privileged command with exit 127."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    os.symlink(shutil.which("sh"), bindir / "sh")                       # sh only: no sudo, no coreutils
    monkeypatch.setenv("PATH", str(bindir))
    r = client.post(f"/api/devices/{device_id}/script", headers=admin, json={"script": "echo no-sudo-needed"})
    assert r.status_code == 200 and r.json()["rc"] == 0, r.text
    assert r.json()["output"].strip() == "no-sudo-needed"
