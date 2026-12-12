"""End-to-end test of the real Linux/macOS agent (backend/app/agent_files/agent.sh) against a live server.

A uvicorn server runs in a thread; the agent script is enrolled with a real enrolment key and polls it over HTTP, exactly like a
managed computer would. The device then goes through the real collector script, parser, compliance engine and actions."""
import re
import os
import shutil
import socket
import subprocess
import sys
import threading
import time

import pytest

IS_LINUX = sys.platform.startswith("linux")
pytestmark = pytest.mark.skipif(shutil.which("sh") is None or shutil.which("curl") is None or sys.platform == "win32",
                                reason="needs a POSIX sh and curl")
linux_only = pytest.mark.skipif(not IS_LINUX, reason="needs a real Linux userland (lscpu, GNU ps/df, /proc)")


@pytest.fixture(scope="module")
def live_server(client):
    import uvicorn
    from app.main import app
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="off"))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close()
            break
        except OSError:
            time.sleep(0.1)
    yield f"http://127.0.0.1:{port}"
    srv.should_exit = True
    t.join(5)


@pytest.fixture(scope="module")
def agent_proc(client, admin, live_server, tmp_path_factory):
    from app import agent
    d = tmp_path_factory.mktemp("agent")
    script = d / "agent.sh"
    script.write_text(agent.agent_source("linux"))
    conf = d / "agent.conf"
    key = agent.new_enroll_key(1, "test", "pytest")
    conf.write_text(f'ITC_SERVER="{live_server}"\nITC_ENROLL="{key}"\nITC_PIN=""\nITC_UID="itest-0001"\n')
    env = {**os.environ, "ITC_CONF": str(conf), "TMPDIR": str(d)}
    r = subprocess.run(["sh", str(script), "--enroll"], env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr + r.stdout
    assert "ITC_TOKEN=" in conf.read_text() and "ITC_ENROLL" not in conf.read_text()
    p = subprocess.Popen(["sh", str(script)], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    yield p
    p.terminate()
    p.wait(10)


@pytest.fixture(scope="module")
def device_id(client, admin, agent_proc):
    from app import db
    for _ in range(100):
        d = db.one("SELECT id FROM devices WHERE agent_uid='itest-0001'")
        if d:
            break
        time.sleep(0.1)
    assert d, "the agent did not enrol"
    return d["id"]


def _wait_task(client, headers, tid, timeout=120):
    t0 = time.time()
    while time.time() - t0 < timeout:
        t = client.get(f"/api/tasks/{tid}", headers=headers).json()
        if t["status"] in ("done", "failed"):
            return t
        time.sleep(0.5)
    raise AssertionError("task timed out")


def test_enrolment_rejects_bad_keys_and_unknown_tokens(client, live_server):
    import httpx
    r = httpx.post(live_server + "/api/agent/enroll", content="os=linux\nhostname=x\ntoken=enr_nope\n")
    assert r.status_code == 403
    r = httpx.post(live_server + "/api/agent/poll", content="os=linux\n", headers={"Authorization": "Bearer agt_nope"})
    assert r.status_code == 401


def test_ping_agent(client, admin, device_id):
    r = client.post(f"/api/devices/{device_id}/test", headers=admin)
    assert r.status_code == 200 and r.json()["ok"] and r.json()["hostname"], r.text
    d = client.get(f"/api/devices/{device_id}", headers=admin).json()
    assert d["agent"]["installed"] and d["agent"]["online"] and d["status"] == "online"


def test_one_time_cleanup_job_runs_once(client, admin, device_id):
    from app import db
    for _ in range(60):
        d = db.one("SELECT cleanup_done FROM devices WHERE id=?", (device_id,))
        if d["cleanup_done"]:
            break
        time.sleep(0.5)
    assert d["cleanup_done"] == 1
    jobs = db.q("SELECT status FROM agent_jobs WHERE device_id=? AND kind='cleanup'", (device_id,))
    assert len(jobs) == 1 and jobs[0]["status"] == "done"


def test_device_without_agent_gets_a_clear_error(client, admin):
    did = client.post("/api/devices", headers=admin, json={"name": "noagent", "address": "10.77.0.1", "os_family": "linux"}).json()["id"]
    r = client.post(f"/api/devices/{did}/test", headers=admin)
    assert r.status_code in (424, 502) and "no agent" in r.json()["detail"].lower()


def test_inventory_scan_stores_results(client, admin, device_id):
    tid = client.post(f"/api/devices/{device_id}/scan", headers=admin, json={"mode": "inventory"}).json()["task_id"]
    t = _wait_task(client, admin, tid)
    assert t["status"] == "done", t["log"]
    d = client.get(f"/api/devices/{device_id}", headers=admin).json()
    assert d["status"] == "online" and d["last_scan"]
    assert d["info"]["os_name"] and d["info"]["os_family"] == ("linux" if IS_LINUX else "macos")
    assert d["compliance_score"] is not None and len(d["compliance"]) >= 10
    assert isinstance(client.get(f"/api/devices/{device_id}/software", headers=admin).json(), list)


@linux_only
def test_linux_inventory_details(client, admin, device_id):
    d = client.get(f"/api/devices/{device_id}", headers=admin).json()
    assert d["info"]["ram_mb"] > 0 and d["info"]["cores"] > 0


@linux_only
def test_management_actions_linux(client, admin, device_id):
    r = client.post(f"/api/devices/{device_id}/actions/disk", headers=admin, json={"params": {}})
    assert r.status_code == 200 and r.json()["rc"] == 0 and "Filesystem" in r.json()["output"]


def test_action_rbac_and_injection_guards(client, admin, viewer, device_id):
    assert client.post(f"/api/devices/{device_id}/actions/reboot", headers=viewer, json={"params": {}}).status_code == 403
    marker = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pwned.marker")
    r = client.post(f"/api/devices/{device_id}/actions/service_restart", headers=admin, json={"params": {"name": f"x; touch {marker}"}})
    assert r.status_code == 400
    assert not os.path.exists(marker)


def test_run_script_is_admin_only_audited_and_separates_stderr(client, admin, tech, device_id):
    assert client.post(f"/api/devices/{device_id}/script", headers=tech, json={"script": "echo hi"}).status_code == 403
    r = client.post(f"/api/devices/{device_id}/script", headers=admin, json={"script": "echo itcenteral-ok; echo oops >&2; exit 3"})
    j = r.json()
    assert j["rc"] == 3 and "itcenteral-ok" in j["output"] and "oops" in j["output"]
    log = client.get("/api/audit?q=run_script&size=50", headers=admin).json()["rows"]
    assert any(a["action"] == "run_script" for a in log)


def test_script_timeout_is_enforced(client, admin, device_id):
    from app import agent, db
    d = db.one("SELECT * FROM devices WHERE id=?", (device_id,))
    r = agent.run(d, "sleep 30", timeout=3)
    assert r.rc == 124


def test_vuln_scan_builds_findings_offline(client, admin, device_id, monkeypatch):
    from app import vulns
    monkeypatch.setattr(vulns, "scan_packages", lambda d: ([], "mocked"))
    tid = client.post(f"/api/devices/{device_id}/scan", headers=admin, json={"mode": "vulns"}).json()["task_id"]
    assert _wait_task(client, admin, tid)["status"] == "done"
    findings = client.get(f"/api/devices/{device_id}/findings", headers=admin).json()
    assert any(f["kind"] == "config" for f in findings)


def test_deployment_runs_through_the_agent(client, admin, device_id):
    pid = client.post("/api/packages", headers=admin, json={"name": "echo-pkg", "defs": {k: {"type": "script", "script": "echo deploying; exit 0"} for k in ("linux", "macos")}}).json()["id"]
    did = client.post("/api/deployments", headers=admin, json={"package_id": pid, "action": "install", "device_ids": [device_id]}).json()["id"]
    for _ in range(60):
        d = client.get(f"/api/deployments/{did}", headers=admin).json()
        if d["status"] != "running":
            break
        time.sleep(0.5)
    assert d["status"] == "success", d
    assert "deploying" in d["runs"][0]["output"]


def test_queued_job_for_offline_device_expires_with_a_clear_message(client, admin):
    from app import agent, db
    did = db.insert("devices", name="ghost", address="10.77.0.9", os_family="linux", protocol="agent", agent_token_hash="x", agent_seen=time.time() - 3600, status="offline")
    d = db.one("SELECT * FROM devices WHERE id=?", (did,))
    with pytest.raises(agent.AgentError, match="offline"):
        agent.run(d, "echo hi", timeout=5)


def test_installers_embed_server_key_and_agent(client, admin):
    for os_key, marker in (("windows", "New-ScheduledTaskAction"), ("linux", "systemctl"), ("macos", "launchctl")):
        r = client.post("/api/agent/installer", headers=admin, json={"os": os_key, "days": 1, "server": "https://itc.example.com:8787"})
        assert r.status_code == 200 and marker in r.text and "enr_" in r.text and re.search(re.escape("https://itc.example.com:8787"), r.text)
        assert "__VERSION__" not in r.text and "@AGENT@" not in r.text
    assert client.post("/api/agent/installer", headers=admin, json={"os": "windows", "server": "javascript:alert(1)"}).status_code == 400


def test_long_job_reports_progress_and_is_not_given_up_on(client, admin, device_id):
    """An agent that is busy with a long job keeps reporting in, so the job is neither failed early nor lost; its output so far is visible."""
    import threading
    from app import agent, db
    d = db.one("SELECT * FROM devices WHERE id=?", (device_id,))
    seen = []
    res = {}
    t = threading.Thread(target=lambda: res.update(r=agent.run(d, "echo step-one 42%; sleep 20; echo step-two", timeout=120, queue=True, progress=seen.append)))
    t.start(); t.join(90)
    assert not t.is_alive() and res["r"].rc == 0 and "step-two" in res["r"].out
    assert any("step-one" in x for x in seen), seen             # the heartbeat carried the output so far


def test_silent_agent_job_is_expired_with_a_clear_reason(client, admin, device_id):
    import time
    from app import agent, db
    d = db.one("SELECT * FROM devices WHERE id=?", (device_id,))
    jid = db.insert("agent_jobs", device_id=d["id"], kind="script", payload="", status="sent", created=time.time() - 400, started=time.time() - 400,
                    timeout=60, actor="t", expires=time.time() - 300, beat=time.time() - agent.STALL_AFTER - 5)
    j = agent.wait_for(jid)
    assert j["status"] == "expired"


def test_heartbeat_keeps_a_busy_agent_online_and_busy_is_explained(client, admin, device_id, monkeypatch):
    import time
    from app import agent, db
    ghost = db.insert("devices", name="ghost-busy", address="ghost.invalid", os_family="linux", protocol="agent", status="online", agent_token_hash="x" * 64, agent_seen=time.time() - 500)
    jid = db.insert("agent_jobs", device_id=ghost, kind="script", payload="", status="sent", created=time.time(), started=time.time() - 30, timeout=600, actor="t", expires=time.time() + 600)
    assert agent.beat(jid, ghost, "working 10%")
    dd = db.one("SELECT agent_seen,status FROM devices WHERE id=?", (ghost,))
    assert time.time() - dd["agent_seen"] < 5 and dd["status"] == "online"       # a heartbeat counts as being seen
    monkeypatch.setattr(agent, "PICKUP_WITHIN", 1)
    try:
        agent.run(db.one("SELECT * FROM devices WHERE id=?", (ghost,)), "echo x", timeout=10)
        assert False, "a busy agent cannot take a second job"
    except agent.AgentError as e:
        assert "busy with another job" in str(e)
    db.run("DELETE FROM agent_jobs WHERE device_id=?", (ghost,)); db.run("DELETE FROM devices WHERE id=?", (ghost,))


def test_agent_writes_agent_log(client, admin, device_id, agent_proc):
    import glob, tempfile, os
    from app import agent
    logs = glob.glob(os.path.join(tempfile.gettempdir(), "pytest-of-*", "pytest-current", "agent*", "agent.log"))
    assert logs, "agent.log should sit next to the agent script"
    text = open(logs[0]).read()
    assert "enrolment succeeded" in text and "starting" in text and "started" in text      # enrolment, start-up and the jobs the earlier tests ran
    r = client.get(f"/api/agent/{device_id}/log", headers=admin)                              # the console can read it through the agent
    assert r.status_code == 200 and "text" in r.json()


def test_finishing_a_job_marks_the_agent_seen_and_old_agents_are_busy_not_offline(client, admin, device_id):
    import time
    from app import agent, db
    ghost = db.insert("devices", name="ghost-old", address="ghost2.invalid", os_family="linux", protocol="agent", status="online", agent_token_hash="y" * 64, agent_seen=time.time() - 200)
    jid = db.insert("agent_jobs", device_id=ghost, kind="script", payload="", status="sent", created=time.time(), started=time.time() - 150, timeout=180, actor="t", expires=time.time() + 600)
    try:
        agent.run(db.one("SELECT * FROM devices WHERE id=?", (ghost,)), "echo x", timeout=10)
        assert False
    except agent.AgentError as e:
        assert "busy with another job" in str(e) and "offline" not in str(e)      # silent only because it is working
    assert agent.finish(jid, ghost, 0, "ok")
    assert agent.online(db.one("SELECT * FROM devices WHERE id=?", (ghost,)))      # its result proves it is alive
    db.run("DELETE FROM agent_jobs WHERE device_id=?", (ghost,)); db.run("DELETE FROM devices WHERE id=?", (ghost,))
