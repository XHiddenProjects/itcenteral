"""v0.0.6 features: names, MFA, API keys, docs protection, mobile MDM, lifecycle, server config, plugins, uploads, clean URLs."""
import base64
import io
import json
import zipfile

import pytest

from conftest import make_user


# ----------------------------------------------------------------------------------------------- names
def test_short_name_strips_domain():
    from app.names import short_name
    assert short_name("host.corp.example.com") == "host"
    assert short_name("Laptop.local") == "Laptop"
    assert short_name("server") == "server"
    assert short_name("10.0.0.5") == "10.0.0.5"


# ----------------------------------------------------------------------------------------------- MFA
def test_totp_matches_rfc6238_vector():
    from app import mfa
    secret = base64.b32encode(b"12345678901234567890").decode()
    assert mfa._code(secret, 1) == "287082"  # RFC 6238 appendix B, T=59s


def test_mfa_login_flow_and_backup_codes(client, admin):
    from app import mfa, security
    security._fail.clear()  # other tests make failed logins from the same test client address
    h = make_user(client, admin, "mia", "technician")
    r = client.post("/api/auth/mfa/setup", headers=h, json={"password": "another long password"})
    assert r.status_code == 200, r.text
    secret = r.json()["secret"]
    assert r.json()["qr"].startswith("data:image/svg+xml")
    assert client.post("/api/auth/mfa/enable", headers=h, json={"code": "000000"}).status_code == 400
    e = client.post("/api/auth/mfa/enable", headers=h, json={"code": mfa._code(secret, mfa.now_step())})
    assert e.status_code == 200, e.text
    codes = e.json()["backup_codes"]
    assert len(codes) == 10

    login = client.post("/api/auth/login", json={"username": "mia", "password": "another long password"}).json()
    assert login["mfa_required"] and "token" not in login
    # the challenge token is not a session
    assert client.get("/api/auth/me", headers={"Authorization": "Bearer " + login["mfa_token"]}).status_code == 401
    ok = client.post("/api/auth/login/mfa", json={"mfa_token": login["mfa_token"], "code": mfa._code(secret, mfa.now_step() + 1)})
    assert ok.status_code == 200, ok.text
    # a code can only be used once
    again = client.post("/api/auth/login/mfa", json={"mfa_token": login["mfa_token"], "code": mfa._code(secret, mfa.now_step() + 1)})
    assert again.status_code == 401
    # backup codes work exactly once
    from app import security
    for expect in (200, 401):
        security._fail.clear()  # earlier deliberate failures must not lock this check out
        t = client.post("/api/auth/login", json={"username": "mia", "password": "another long password"}).json()["mfa_token"]
        assert client.post("/api/auth/login/mfa", json={"mfa_token": t, "code": codes[0]}).status_code == expect
    security._fail.clear()  # the deliberate bad codes above tripped the brute-force lockout, which is itself correct
    # admin reset clears it
    uid = next(u["id"] for u in client.get("/api/users", headers=admin).json() if u["username"] == "mia")
    assert client.post(f"/api/users/{uid}/mfa/reset", headers=admin).status_code == 200
    assert "token" in client.post("/api/auth/login", json={"username": "mia", "password": "another long password"}).json()


def test_api_keys(client, admin):
    r = client.post("/api/auth/keys", headers=admin, json={"name": "ci"})
    assert r.status_code == 200, r.text
    key = r.json()["key"]
    assert key.startswith("itc_")
    kh = {"Authorization": "Bearer " + key}
    assert client.get("/api/auth/me", headers=kh).json()["username"] == "admin"
    assert key not in json.dumps(client.get("/api/auth/keys", headers=admin).json())  # stored only as a hash
    assert client.post("/api/auth/keys", headers=kh, json={"name": "x"}).status_code == 403  # keys cannot mint keys
    kid = client.get("/api/auth/keys", headers=admin).json()[0]["id"]
    assert client.delete(f"/api/auth/keys/{kid}", headers=admin).status_code == 200
    assert client.get("/api/auth/me", headers=kh).status_code == 401


# ----------------------------------------------------------------------------------------------- docs
def test_docs_password_protection(client, admin, viewer):
    sid = client.post("/api/docs/spaces", headers=admin, json={"name": "Runbooks"}).json()["id"]
    pid = client.post("/api/docs/pages", headers=admin, json={"space_id": sid, "title": "DNS", "body": "# secret\n"}).json()["id"]
    assert client.put(f"/api/docs/spaces/{sid}", headers=admin, json={"name": "Runbooks", "editor": "markdown", "password": "a-long-doc-password"}).status_code == 200
    assert client.get(f"/api/docs/spaces/{sid}/pages", headers=admin).status_code == 423
    assert client.get(f"/api/docs/pages/{pid}", headers=admin).status_code == 423
    bad = client.post(f"/api/docs/spaces/{sid}/unlock", headers=admin, json={"password": "wrong-wrong-wrong"})
    assert bad.status_code in (401, 403)
    tok = client.post(f"/api/docs/spaces/{sid}/unlock", headers=admin, json={"password": "a-long-doc-password"}).json()["token"]
    h = {**admin, "X-Doc-Unlock": tok}
    assert client.get(f"/api/docs/pages/{pid}", headers=h).json()["body"].startswith("# secret")
    # an unlock token belongs to the user who unlocked
    assert client.get(f"/api/docs/pages/{pid}", headers={**viewer, "X-Doc-Unlock": tok}).status_code == 423
    # search never leaks locked content
    assert "secret" not in json.dumps(client.get("/api/docs/search?q=secret", headers=admin).json())


def test_docs_versions_and_conflict(client, admin):
    sid = client.post("/api/docs/spaces", headers=admin, json={"name": "Wiki"}).json()["id"]
    p = client.post("/api/docs/pages", headers=admin, json={"space_id": sid, "title": "A", "editor": "blocks", "body": "x"}).json()["id"]
    cur = client.get(f"/api/docs/pages/{p}", headers=admin).json()
    body = {"title": "A", "body": "v2", "editor": "blocks", "blocks": [{"id": "1", "type": "text", "text": "v2"}], "tags": "", "parent_id": None, "base_version": cur["version"]}
    assert client.put(f"/api/docs/pages/{p}", headers=admin, json=body).status_code == 200
    assert client.put(f"/api/docs/pages/{p}", headers=admin, json=body).status_code == 409  # stale base_version
    assert len(client.get(f"/api/docs/pages/{p}/versions", headers=admin).json()) >= 1


# ----------------------------------------------------------------------------------------------- mobile MDM
def test_mobile_checkin_and_compliance(client, admin):
    d = client.post("/api/devices", headers=admin, json={"name": "pixel", "os_family": "android"})
    assert d.status_code == 200, d.text
    did = d.json()["id"]
    tok = client.post(f"/api/devices/{did}/mobile-token", headers=admin).json()["token"]
    assert tok.startswith("mdt_")
    posture = {"os_version": "14", "passcode_set": True, "encrypted": True, "jailbroken": True}
    assert client.post("/api/mobile/checkin", json=posture, headers={"X-Device-Token": "mdt_nope"}).status_code == 401
    assert client.post("/api/mobile/checkin", json=posture, headers={"X-Device-Token": tok}).status_code == 200
    dev = client.get(f"/api/devices/{did}", headers=admin).json()
    assert dev["mobile"] and dev["status"] == "online"
    checks = {c["check_id"]: c["result"] for c in dev["compliance"]}
    assert checks["AND-ROOT"] == "fail" and checks["AND-ENC"] == "pass"  # a rooted phone must not pass


# ----------------------------------------------------------------------------------------------- lifecycle
def test_deleting_device_makes_host_unmanaged(client, admin):
    from app import db
    db.run("INSERT INTO net_assets(address,hostname,first_seen,last_seen) VALUES('10.77.0.9','box.corp.local',1,1)")
    did = client.post("/api/devices", headers=admin, json={"name": "box", "address": "10.77.0.9", "os_family": "linux"}).json()["id"]
    row = next(a for a in client.get("/api/network/assets", headers=admin).json() if a["address"] == "10.77.0.9")
    assert row["device_id"] == did and row["hostname"] == "box"  # managed, and only the computer name is shown
    assert client.delete(f"/api/devices/{did}", headers=admin).status_code == 200
    row = next(a for a in client.get("/api/network/assets", headers=admin).json() if a["address"] == "10.77.0.9")
    assert row["device_id"] is None
    # a duplicate address+port is refused with a clear status instead of a 500
    a = client.post("/api/devices", headers=admin, json={"name": "d1", "address": "10.77.0.20", "os_family": "linux"})
    assert a.status_code == 200
    assert client.post("/api/devices", headers=admin, json={"name": "d2", "address": "10.77.0.20", "os_family": "linux"}).status_code == 409


# ----------------------------------------------------------------------------------------------- server config / updates
def test_server_config_validation(client, admin, viewer):
    base = {"host": "127.0.0.1", "port": 8765, "session_hours": 12, "workers": 4, "allow_public_scan": False, "log_level": "INFO", "tls_cert": "", "tls_key": ""}
    assert client.get("/api/settings/server", headers=viewer).status_code == 403
    assert client.put("/api/settings/server", headers=admin, json={**base, "host": "not a host!"}).status_code == 400
    assert client.put("/api/settings/server", headers=admin, json={**base, "tls_cert": "/x.pem"}).status_code == 400
    assert client.put("/api/settings/server", headers=admin, json={**base, "tls_cert": "/nope.pem", "tls_key": "/nope.key"}).status_code == 400
    assert client.put("/api/settings/server", headers=admin, json={**base, "port": 70000}).status_code == 422


def test_update_repo_is_not_exposed_or_editable(client, admin, monkeypatch):
    """Offline: CI machines can reach GitHub, and real release data legitimately contains download URLs."""
    from app import updater

    class Resp:
        status_code = 200

        def json(self):
            return {"tag_name": "v9.9.9", "assets": [], "body": "notes"}
    monkeypatch.setattr(updater.requests, "get", lambda *a, **k: Resp())
    r = client.get("/api/update/check", headers=admin)
    assert r.status_code == 200 and r.json()["available"] is True
    for k in ("repo", "page", "source"):
        assert k not in r.json() or r.json()[k] is None
    assert client.put("/api/settings/update", headers=admin, json={"repo": "evil/repo"}).status_code in (404, 405)
    assert "repo" not in client.get("/api/settings", headers=admin).json()
    # an unexpected HTTP status becomes a readable error, not a 500
    Resp.status_code = 500
    assert client.get("/api/update/check", headers=admin).status_code == 409


# ----------------------------------------------------------------------------------------------- plugins
def _zip(files: dict) -> str:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for n, c in files.items():
            z.writestr(n, c)
    return base64.b64encode(b.getvalue()).decode()


def test_plugin_install_is_static_only(client, admin):
    man = json.dumps({"id": "demo-theme", "name": "Demo", "version": "1", "themes": [{"id": "demo", "name": "Demo", "dark": True, "css": "t.css"}]})
    bad = client.post("/api/plugins/install", headers=admin, json={"zip_base64": _zip({"plugin.json": man, "plugin.py": "print(1)"})})
    assert bad.status_code == 400
    slip = client.post("/api/plugins/install", headers=admin, json={"zip_base64": _zip({"plugin.json": man, "../evil.css": "x"})})
    assert slip.status_code == 400
    ok = client.post("/api/plugins/install", headers=admin, json={"zip_base64": _zip({"plugin.json": man, "t.css": "[data-theme=demo]{color-scheme:dark}"})})
    assert ok.status_code == 200, ok.text
    assert client.get("/plugin-assets/demo-theme/t.css").status_code == 404  # not served until enabled
    assert client.put("/api/plugins/demo-theme/enabled", headers=admin, json={"enabled": True}).status_code == 200
    assert client.get("/plugin-assets/demo-theme/t.css").status_code == 200
    assert any(p["id"] == "demo-theme" and p["themes"] for p in client.get("/api/plugins/active", headers=admin).json())
    assert client.delete("/api/plugins/demo-theme", headers=admin).status_code == 200


def test_builtin_example_plugins_are_valid():
    from app import plugins
    found = plugins.discover()
    for pid in ("theme-ocean", "hello-page", "python-audit-log"):
        assert pid in found, pid


# ----------------------------------------------------------------------------------------------- hooks
def test_hook_events_are_buffered(client, admin):
    from app import hooks
    hooks.emit("device.discovered", {"name": "x"})
    r = client.get("/api/events?since=0", headers=admin).json()
    assert any(e["event"] == "device.discovered" for e in r["events"]) and r["last"] >= 1


def test_webhook_rejects_unsafe_targets(client, admin):
    r = client.post("/api/webhooks", headers=admin, json={"name": "meta", "url": "http://169.254.169.254/latest", "events": "*"})
    assert r.status_code == 400


# ----------------------------------------------------------------------------------------------- clean URLs
def test_clean_urls(client):
    for p in ("/", "/devices", "/devices/12", "/settings/server", "/docs/1/2"):
        r = client.get(p)
        assert r.status_code == 200 and "text/html" in r.headers["content-type"], p
    assert client.get("/index.html", follow_redirects=False).status_code in (301, 302, 307, 308)
    assert client.get("/portal").status_code == 200
    assert client.get("/portal.html", follow_redirects=False).status_code in (301, 302, 307, 308)
    assert client.get("/app.css").status_code == 200
    assert client.get("/vendor/mermaid.min.js").status_code == 200
    assert client.get("/api/does-not-exist").status_code == 404  # API misses are not swallowed by the SPA fallback


# ----------------------------------------------------------------------------------------------- uploads
def _upload(client, h, name, data=b"payload-bytes"):
    return client.post(f"/api/packages/upload?filename={name}", headers={**h, "Content-Type": "application/octet-stream"}, content=data)


def test_upload_permissions_and_validation(client, admin, tech):
    assert _upload(client, tech, "a.msi").status_code == 403
    assert _upload(client, admin, "a.sh").status_code == 400            # not an installer type
    assert _upload(client, admin, "..%2Fevil.msi").status_code == 400    # no path tricks in names
    assert _upload(client, admin, "empty.msi", b"").status_code == 400
    r = _upload(client, admin, "tool.msi", b"MSI-BYTES")
    assert r.status_code == 200, r.text
    import hashlib
    assert r.json()["sha256"] == hashlib.sha256(b"MSI-BYTES").hexdigest() and r.json()["size"] == 9


def test_upload_size_limit(client, admin, monkeypatch):
    from app import deploy
    monkeypatch.setattr(deploy, "MAX_UPLOAD", 10)
    assert _upload(client, admin, "big.msi", b"x" * 50).status_code in (400, 413)
    assert not list(deploy.UPLOAD_DIR.glob(".part-*"))  # partial files are cleaned up


def test_package_from_uploaded_file(client, admin):
    sha = _upload(client, admin, "setup.msi", b"installer-1").json()["sha256"]
    ok = client.post("/api/packages", headers=admin, json={"name": "App", "defs": {"windows": {"type": "msi", "file": sha, "args": "/qn"}}})
    assert ok.status_code == 200, ok.text
    stored = next(p for p in client.get("/api/packages", headers=admin).json() if p["name"] == "App")["defs"]["windows"]
    assert stored["sha256"] == sha and stored["filename"] == "setup.msi" and "url" not in stored
    # the client cannot claim a file that was never uploaded, or one of the wrong type
    assert client.post("/api/packages", headers=admin, json={"name": "B", "defs": {"windows": {"type": "msi", "file": "0" * 64}}}).status_code == 400
    exe = _upload(client, admin, "setup.exe", b"exe-bytes").json()["sha256"]
    assert client.post("/api/packages", headers=admin, json={"name": "C", "defs": {"windows": {"type": "msi", "file": exe}}}).status_code == 400
    assert client.post("/api/packages", headers=admin, json={"name": "D", "defs": {"linux": {"type": "deb"}}}).status_code == 400
    # URL packages still work and still demand a hash
    assert client.post("/api/packages", headers=admin, json={"name": "E", "defs": {"windows": {"type": "msi", "url": "https://x.example/a.msi"}}}).status_code == 400


def test_gc_removes_unreferenced_files(client, admin):
    from app import db, deploy
    info = _upload(client, admin, "orphan.msi", b"orphan-bytes").json()
    assert deploy.file_path(info["sha256"]).is_file()
    deploy.gc_files()
    assert deploy.file_path(info["sha256"]).is_file()  # a day of grace for fresh uploads
    db.run("UPDATE package_files SET created=1 WHERE sha256=?", (info["sha256"],))
    deploy.gc_files()
    assert not deploy.file_path(info["sha256"]).exists()


def test_download_link_is_one_device_and_short_lived(client, admin, monkeypatch):
    from app import deploy
    sha = _upload(client, admin, "dl.msi", b"dl-bytes").json()["sha256"]
    monkeypatch.setattr(deploy, "_server_url_for", lambda addr: "http://10.0.0.1:8765")
    link = deploy.make_link(sha, {"address": "192.0.2.50"})
    tok = link.rsplit("/", 1)[1]
    assert link.startswith("http://10.0.0.1:8765/dl/")
    assert client.get(f"/dl/{tok}").status_code == 404                   # TestClient's address is not the device's
    assert deploy.redeem_link(tok, "192.0.2.50") is not None
    assert deploy.redeem_link(tok, "192.0.2.50") is not None
    assert deploy.redeem_link(tok, "192.0.2.50") is None                 # only two uses
    assert deploy.redeem_link("nope", "192.0.2.50") is None


def test_build_commands_for_uploaded_files():
    from app import deploy
    sha = "ab" * 32
    win = deploy.build_command("windows", {"type": "msi", "file": sha, "sha256": sha}, "install", link="http://10.0.0.1:8765/dl/T")
    assert "http://10.0.0.1:8765/dl/T" in win and sha.upper() in win and "SHA256 mismatch" in win
    deb = deploy.build_command("linux", {"type": "deb", "file": sha, "sha256": sha}, "install", remote="/tmp/od_x.deb")
    assert "sha256sum -c" in deb and "apt-get install -y /tmp/od_x.deb" in deb and "rm -f /tmp/od_x.deb" in deb
    with pytest.raises(Exception):
        deploy.build_command("linux", {"type": "deb", "file": sha, "sha256": sha}, "uninstall")  # needs the package name
    assert "dpkg -r htop" in deploy.build_command("linux", {"type": "deb", "file": sha, "sha256": sha, "name": "htop"}, "uninstall")
    pkg = deploy.build_command("macos", {"type": "pkg_url", "file": sha, "sha256": sha}, "install", remote="/tmp/od_y.pkg")
    assert "installer -pkg /tmp/od_y.pkg" in pkg and "curl" not in pkg


def test_deploy_pushes_file_over_sftp_then_runs(client, admin, monkeypatch):
    """The Unix path: copy with put(), verify + install with run(), nothing downloaded by the device."""
    from app import connectors, deploy, db
    sha = _upload(client, admin, "tool.deb", b"deb-bytes").json()["sha256"]
    did = client.post("/api/devices", headers=admin, json={"name": "u1", "address": "10.88.0.1", "os_family": "linux"}).json()["id"]
    calls = []

    class Fake:
        def put(self, local, remote):
            calls.append(("put", open(local, "rb").read(), remote))

        def run(self, cmd, timeout=0, sudo=False):
            calls.append(("run", cmd))
            return connectors.Result(0, "installed")

        def close(self):
            pass
    monkeypatch.setattr(connectors, "connect", lambda dev: Fake())
    dev = db.one("SELECT * FROM devices WHERE id=?", (did,))
    dep = deploy.start({"id": 1, "name": "T", "defs": json.dumps({"linux": {"type": "deb", "file": sha, "sha256": sha, "filename": "tool.deb"}})}, "install", [dev], "admin")
    import time
    for _ in range(50):
        run = db.one("SELECT * FROM deployment_runs WHERE deployment_id=?", (dep,))
        if run["status"] not in ("pending", "running"):
            break
        time.sleep(0.1)
    assert run["status"] == "success", run
    assert calls[0][0] == "put" and calls[0][1] == b"deb-bytes" and calls[0][2].startswith("/tmp/od_") and calls[0][2].endswith(".deb")
    assert calls[1][0] == "run" and calls[0][2] in calls[1][1]


# ----------------------------------------------------------------------------------------------- no internal server errors
def test_no_get_endpoint_returns_500(admin):
    from fastapi.testclient import TestClient
    from app.main import app
    bad = []
    with TestClient(app, raise_server_exceptions=False) as c:
        for r in app.routes:
            path = getattr(r, "path", "")
            if "GET" not in getattr(r, "methods", ()) or "{" in path or not path.startswith("/api") or path in ("/api/update/check", "/api/ad/autodetect"):
                continue
            resp = c.get(path, headers=admin)
            if resp.status_code >= 500 and resp.status_code != 502:
                bad.append((path, resp.status_code, resp.text[:120]))
    assert not bad, bad


def test_unhandled_errors_return_a_reference_not_a_traceback(monkeypatch):
    from fastapi.testclient import TestClient
    from app import main
    monkeypatch.setattr(main.db, "q", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("secret internals /etc/passwd")))
    with TestClient(main.app, raise_server_exceptions=False) as c:
        r = c.get("/api/setup/status")
        assert r.status_code in (200, 500)
        if r.status_code == 500:
            assert "secret internals" not in r.text and "Traceback" not in r.text and "ref" in r.text.lower()


def test_path_traversal_is_refused(client, admin):
    for p in ("/..%2f..%2fetc/passwd", "/%2e%2e/backend/app/main.py", "/frontend/../../backend/app/main.py", "/plugin-assets/theme-ocean/..%2f..%2fplugin.json"):
        r = client.get(p)
        assert r.status_code in (200, 404) and "FRONTEND_DIR" not in r.text and "root:" not in r.text, p
    from app import deploy
    with pytest.raises(Exception):
        deploy.file_path("../../etc/passwd")
    from app.main import _static_file
    assert _static_file("../backend/app/main.py") is None and _static_file("app.css") is not None
