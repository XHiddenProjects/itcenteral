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
    for pid in ("theme-swapper", "hello-page", "python-audit-log"):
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
    for p in ("/..%2f..%2fetc/passwd", "/%2e%2e/backend/app/main.py", "/frontend/../../backend/app/main.py", "/plugin-assets/theme-swapper/..%2f..%2fplugin.json"):
        r = client.get(p)
        assert r.status_code in (200, 404) and "FRONTEND_DIR" not in r.text and "root:" not in r.text, p
    from app import deploy
    with pytest.raises(Exception):
        deploy.file_path("../../etc/passwd")
    from app.main import _static_file
    assert _static_file("../backend/app/main.py") is None and _static_file("app.css") is not None


def test_unreadable_secret_is_a_clear_error_not_a_crash(client, admin, monkeypatch):
    """A secret sealed with another vault key used to surface as a raw InvalidToken traceback (HTTP 500)."""
    from cryptography.fernet import Fernet
    from app import ad, db, security
    blob = Fernet(Fernet.generate_key()).encrypt(b'{"p":"x"}')  # sealed with some other key
    with pytest.raises(Exception) as ei:
        security.unseal(blob)
    assert "vault.key" in str(ei.value) and type(ei.value).__name__ == "VaultError"
    monkeypatch.setattr(ad, "get_config", lambda: {"server": "dc.example", "port": 389, "use_ssl": False, "bind_user": "u", "bind_password": blob.decode()})
    r = client.get("/api/ad/users?q=a", headers=admin)
    assert r.status_code == 400 and "vault.key" in r.json()["detail"]


def test_enrolment_urls_and_enrol(client, admin, viewer):
    assert client.get("/api/enroll/urls", headers=viewer).status_code == 403
    r = client.get("/api/enroll/urls", headers={**admin, "Host": "itc.corp.example:8443"}).json()
    assert r["urls"][0] == "http://itc.corp.example:8443" and "listens_on_loopback" in r
    loop = client.get("/api/enroll/urls", headers={**admin, "Host": "127.0.0.1:8787"}).json()
    assert not any("127.0.0.1" in u for u in loop["urls"])  # a loopback address is useless to other machines
    tok = client.post("/api/enroll/token", headers=admin).json()["token"]
    assert client.post("/api/enroll", json={"token": "wrong", "name": "x", "os_family": "linux"}).status_code == 403
    assert tok.startswith("enr_")


def test_winrm_failure_is_reported_as_connect_error_with_a_hint(monkeypatch):
    """A self-signed WinRM certificate used to crash with AttributeError ('device') and hide the real cause."""
    import requests
    from app import connectors
    dev = {"address": "10.9.9.9", "protocol": "winrm-https", "port": None, "os_family": "windows"}
    c = connectors.WinRMConnector(dev, {"username": "u", "password": "p"})

    class Boom:
        def run_ps(self, script):
            raise requests.exceptions.SSLError("CERTIFICATE_VERIFY_FAILED self-signed certificate")
    c.sess = Boom()
    with pytest.raises(connectors.ConnectError) as ei:
        c.run("whoami")
    assert "self-signed" in str(ei.value) and "Allow self-signed" in str(ei.value)


@pytest.mark.parametrize("addr,ok", [("name@company.com", True), ("first.last+tag@sub.example.co.uk", True), ("a@b", False), ("a@b.c", False), ("a b@c.com", False),
                                     ("a..b@c.com", False), (".a@c.com", False), ("a@-c.com", False), ("a@c..com", False), ("a@c.com\nBcc: x@y.com", False),
                                     ("Name <a@c.com>", False), ("a@@c.com", False), (" a@c.com", False), ("", False)])
def test_email_validation_rules(addr, ok):
    from app.validate import valid_email
    assert valid_email(addr) is ok


def test_portal_rejects_bad_email_with_a_field_error(client, admin):
    client.put("/api/settings/portal", headers=admin, json={"enabled": True})
    from app import db, security
    db.set_setting("portal_enabled", True)
    security._fail.clear()
    bad = client.post("/api/portal/tickets", json={"name": "Ann", "email": "ann@localhost", "title": "Printer", "body": "x"})
    assert bad.status_code == 422 and "valid email" in bad.text
    ok = client.post("/api/portal/tickets", json={"name": "Ann", "email": "ann@example.com", "title": "Printer", "body": "x"})
    assert ok.status_code == 200, ok.text


def test_generated_certificate_is_loadable_and_covers_the_names(client, admin, viewer, tmp_path, monkeypatch):
    import ssl
    from cryptography import x509
    from app import tlsgen
    monkeypatch.setattr(tlsgen, "TLS_DIR", tmp_path / "tls")
    assert client.post("/api/settings/server/certificate", headers=viewer, json={"names": ["x"]}).status_code == 403
    d = client.get("/api/settings/server/certificate", headers=admin).json()
    assert "localhost" in d["names"] and d["days"] == 825
    r = client.post("/api/settings/server/certificate", headers=admin, json={"names": ["itc.corp.example", "10.1.2.3", "localhost"], "days": 30})
    assert r.status_code == 200, r.text
    r = r.json()
    ssl.create_default_context(ssl.Purpose.CLIENT_AUTH).load_cert_chain(r["tls_cert"], r["tls_key"])  # the pair matches and is valid PEM
    san = x509.load_pem_x509_certificate(r["cert_pem"].encode()).extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "itc.corp.example" in san.get_values_for_type(x509.DNSName) and "10.1.2.3" in [str(i) for i in san.get_values_for_type(x509.IPAddress)]
    import os, stat
    assert os.stat(r["tls_key"]).st_mode & (stat.S_IRWXG | stat.S_IRWXO) == 0 or os.name == "nt"  # key is private
    assert "BEGIN" not in json.dumps({k: v for k, v in r.items() if k != "cert_pem"})            # the private key itself is never returned
    for bad in (["bad name!"], [], ["-x.com"]):
        assert client.post("/api/settings/server/certificate", headers=admin, json={"names": bad}).status_code == 400
    # the saved pair is accepted by the server settings validation
    base = {"host": "127.0.0.1", "port": 8765, "session_hours": 12, "workers": 4, "allow_public_scan": False, "log_level": "INFO"}
    assert client.put("/api/settings/server", headers=admin, json={**base, "tls_cert": r["tls_cert"], "tls_key": r["tls_key"]}).status_code == 200


def test_starter_knowledge_base(client, admin, viewer):
    from app import db, kb_seed
    kb_seed.seed_once()  # first run: an empty knowledge base gets the starter articles
    titles = {a["title"] for a in client.get("/api/kb", headers=admin).json()}
    assert {t for t, _, _ in kb_seed.ARTICLES} <= titles and len(kb_seed.ARTICLES) >= 10
    assert client.post("/api/kb/starter", headers=viewer).status_code == 403
    assert client.post("/api/kb/starter", headers=admin).json() == {"added": 0}   # nothing duplicated
    db.run("DELETE FROM kb WHERE title=?", ("Roles and who can do what",))
    assert client.post("/api/kb/starter", headers=admin).json() == {"added": 1}
    hits = client.get("/api/kb?q=winrm", headers=admin).json()
    assert any("Windows" in h["title"] for h in hits)
    kb_seed.seed_once()  # never re-seeds once it has run, so deleting articles on purpose sticks


# ----------------------------------------------------------------------------------------------- published docs
def _mkspace(client, admin, name="Public Handbook"):
    sid = client.post("/api/docs/spaces", headers=admin, json={"name": name}).json()["id"]
    page = lambda title, body, parent=None, **kw: client.post("/api/docs/pages", headers=admin, json={"space_id": sid, "title": title, "body": body, "parent_id": parent, **kw}).json()["id"]
    return sid, page


def test_publish_docs_space_end_to_end(client, admin, viewer):
    sid, page = _mkspace(client, admin)
    home = page("Welcome", "# Hi\n\n```bash\necho hello\n```\n")
    child = page("Child", "child body", home)
    draft = page("Draft", "secret draft", hide_public=True)
    kid_of_draft = page("Under draft", "x", draft)
    locked = page("Locked", "locked text", password="a-long-doc-password")
    assert client.get("/api/public/docs/public-handbook").status_code == 404           # nothing is public until published
    assert client.post(f"/api/docs/spaces/{sid}/publish", headers=viewer, json={}).status_code == 403
    r = client.post(f"/api/docs/spaces/{sid}/publish", headers=admin, json={})
    assert r.status_code == 200 and r.json()["path"] == "/docs/public-handbook", r.text
    # anonymous, no Authorization header
    idx = client.get("/api/public/docs/public-handbook")
    assert idx.status_code == 200
    ids = {p["id"] for p in idx.json()["pages"]}
    assert ids == {home, child}, ids                                                   # hidden, protected and orphaned-under-hidden pages are absent
    assert client.get(f"/api/public/docs/public-handbook/pages/{home}").json()["body"].startswith("# Hi")
    for hidden in (draft, kid_of_draft, locked):
        assert client.get(f"/api/public/docs/public-handbook/pages/{hidden}").status_code == 404
    hits = client.get("/api/public/docs/public-handbook/search?q=secret").json()
    assert hits == [] and client.get("/api/public/docs/public-handbook/search?q=child").json()[0]["id"] == child
    # the public address serves the viewer shell; numeric and unknown addresses are still the signed-in app
    pub = client.get("/docs/public-handbook/1-welcome")
    assert pub.status_code == 200 and "pd-main" in pub.text and pub.headers["x-robots-tag"].startswith("noindex")
    assert "pd-main" not in client.get("/docs/1/2").text and "pd-main" not in client.get("/docs/not-a-space").text
    # a password on the space takes it offline, and a protected space cannot be published
    assert client.put(f"/api/docs/spaces/{sid}", headers=admin, json={"name": "Public Handbook", "password": "a-long-doc-password"}).status_code == 200
    assert client.get("/api/public/docs/public-handbook").status_code == 404
    assert client.post(f"/api/docs/spaces/{sid}/publish", headers=admin, json={}).status_code in (400, 423)


def test_publish_slug_rules_and_unpublish(client, admin):
    sid, _ = _mkspace(client, admin, "Slug Test")
    for bad in ("Bad Slug", "123", "api", "a", "--x", "UPPER", "x" * 70, "a b"):
        assert client.post(f"/api/docs/spaces/{sid}/publish", headers=admin, json={"slug": bad}).status_code in (400, 422), bad
    assert client.post(f"/api/docs/spaces/{sid}/publish", headers=admin, json={"slug": "slug-test", "indexing": True}).status_code == 200
    assert "x-robots-tag" not in client.get("/docs/slug-test").headers                  # indexing allowed on request
    other, _ = _mkspace(client, admin, "Another")
    assert client.post(f"/api/docs/spaces/{other}/publish", headers=admin, json={"slug": "slug-test"}).status_code == 409
    assert client.delete(f"/api/docs/spaces/{sid}/publish", headers=admin).status_code == 200
    assert client.get("/api/public/docs/slug-test").status_code == 404


def test_publishing_can_be_switched_off(client, admin):
    sid, _ = _mkspace(client, admin, "Off Switch")
    cur = client.get("/api/docs/settings", headers=admin).json()
    assert client.put("/api/docs/settings", headers=admin, json={**cur, "allow_publishing": False}).status_code == 200
    assert client.post(f"/api/docs/spaces/{sid}/publish", headers=admin, json={}).status_code == 403
    client.put("/api/docs/settings", headers=admin, json={**cur, "allow_publishing": True})


def test_audit_log_is_paged_and_filterable(client, admin, viewer):
    from app import db
    assert client.get("/api/audit", headers=viewer).status_code == 403
    for i in range(130):
        db.run("INSERT INTO audit(ts,actor,action,target,detail,ip) VALUES(?,?,?,?,?,?)", (1000 + i, "zed" if i % 2 else "amy", "bulk_test", f"t{i}", "50% done_ok" if i == 7 else "", "10.0.0.1"))
    m = client.get("/api/audit?page=1&size=50", headers=admin).json()
    assert len(m["rows"]) == 50 and m["size"] == 50 and m["total"] >= 130 and m["pages"] == -(-m["total"] // 50)
    assert m["rows"][0]["id"] > m["rows"][-1]["id"]                                    # newest first
    last = client.get(f"/api/audit?page={m['pages']}&size=50", headers=admin).json()
    assert last["page"] == m["pages"] and 0 < len(last["rows"]) <= 50
    assert client.get("/api/audit?page=9999&size=50", headers=admin).json()["page"] == m["pages"]   # out of range clamps
    assert client.get("/api/audit?size=100000", headers=admin).json()["size"] == 200                 # page size is capped
    assert client.get("/api/audit?page=-3", headers=admin).json()["page"] == 1
    z = client.get("/api/audit?actor=zed&size=200", headers=admin).json()
    assert z["total"] == 65 and all(r["actor"] == "zed" for r in z["rows"])
    assert client.get("/api/audit?q=t129", headers=admin).json()["rows"][0]["target"] == "t129"
    assert client.get("/api/audit?q=50%25 done_ok", headers=admin).json()["total"] == 1             # % and _ are literal, not wildcards
    assert client.get("/api/audit?q=%25", headers=admin).json()["total"] == 1


# ----------------------------------------------------------------------------------------------- GPS plugin
def _img_hosts(resp) -> list:
    """Exact host names listed in the img-src directive of a response's Content-Security-Policy."""
    from urllib.parse import urlparse
    for part in resp.headers["content-security-policy"].split(";"):
        toks = part.split()
        if toks and toks[0] == "img-src":
            return [urlparse(t).hostname for t in toks[1:] if "://" in t]
    return []


def test_gps_plugin(client, admin, viewer, tech):
    from app import security
    # off until enabled, even though it ships with the app
    assert client.get("/api/x/gps/devices", headers=admin).status_code == 404
    assert client.put("/api/plugins/gps/enabled", headers=admin, json={"enabled": True}).status_code == 200
    d = client.post("/api/devices", headers=admin, json={"name": "gps-phone", "address": "10.77.12.34", "os_family": "android"}).json()
    assert "id" in d, d
    did = d["id"]
    assert client.get("/api/x/gps/devices", headers=viewer).status_code == 200
    # viewers cannot change anything
    assert client.post(f"/api/x/gps/devices/{did}/token", headers=viewer, json={}).status_code == 403
    assert client.post(f"/api/x/gps/devices/{did}/location", headers=tech, json={"lat": 91, "lon": 0}).status_code == 400
    assert client.post(f"/api/x/gps/devices/{did}/location", headers=tech, json={"lat": 51.5, "lon": -0.12}).status_code == 200
    tok = client.post(f"/api/x/gps/devices/{did}/token", headers=tech, json={}).json()["token"]
    assert tok.startswith("gpt_")
    security._fail.clear()
    assert client.post("/api/pub/gps/report", headers={"X-Device-Token": "gpt_nope"}, json={}).status_code == 401
    r = client.post("/api/pub/gps/report", headers={"X-Device-Token": tok}, json={"lat": 40.7, "lon": -74.0, "acc": 12})
    assert r.status_code == 200 and r.json()["saved"] and not r.json()["lock"]
    assert client.post("/api/pub/gps/report", headers={"X-Device-Token": tok}, json={"lat": "x", "lon": 1}).status_code == 400
    row = [x for x in client.get("/api/x/gps/devices", headers=viewer).json()["devices"] if x["id"] == did][0]
    assert row["fix"]["lat"] == 40.7 and row["has_token"] and not row["stolen"]
    assert len(client.get(f"/api/x/gps/devices/{did}/trail", headers=viewer).json()["trail"]) == 2
    # on-device reporter: admin only, validated server address, installer served only to the token holder
    pc = client.post("/api/devices", headers=admin, json={"name": "gps-pc", "address": "10.77.12.35", "os_family": "windows"}).json()["id"]
    assert client.post(f"/api/x/gps/devices/{pc}/reporter", headers=tech, json={"server": "http://10.0.0.5:8787"}).status_code == 403
    assert client.post(f"/api/x/gps/devices/{pc}/reporter", headers=admin, json={"server": "javascript:alert(1)"}).status_code == 400
    assert client.post(f"/api/x/gps/devices/{pc}/reporter", headers=admin, json={"server": "http://10.0.0.5:8787/'; rm -rf /"}).status_code == 400
    rep = client.post(f"/api/x/gps/devices/{pc}/reporter", headers=admin, json={"server": "http://10.0.0.5:8787"}).json()
    assert rep["command"].startswith("irm ") and rep["token"] in rep["command"] and not rep["pushed"]
    security._fail.clear()
    assert client.get("/api/pub/gps/install?os=windows&server=http%3A%2F%2F10.0.0.5%3A8787").status_code == 401
    inst = client.get("/api/pub/gps/install?os=windows&server=http%3A%2F%2F10.0.0.5%3A8787", headers={"X-Device-Token": rep["token"]})
    assert inst.status_code == 200 and "Register-ScheduledTask" in inst.text and "lfsvc" in inst.text and rep["token"] not in inst.text
    import base64, re as _re
    payload = _re.search(r"FromBase64String\('([^']+)'\)", inst.text).group(1)
    assert rep["token"] in base64.b64decode(payload).decode() and "LockWorkStation" in base64.b64decode(payload).decode()
    lx = client.post("/api/devices", headers=admin, json={"name": "gps-lx", "address": "10.77.12.36", "os_family": "linux"}).json()["id"]
    lt = client.post(f"/api/x/gps/devices/{lx}/reporter", headers=admin, json={"server": "https://itc.example.com"}).json()
    assert lt["command"].startswith("curl ") and "| sudo sh" in lt["command"]
    assert "geoclue" in client.get("/api/pub/gps/install?os=linux&server=https%3A%2F%2Fitc.example.com", headers={"X-Device-Token": lt["token"]}).text
    assert client.get("/api/pub/gps/install?os=android&server=https%3A%2F%2Fitc.example.com", headers={"X-Device-Token": lt["token"]}).status_code == 400
    # anti-theft: the next report tells the device to lock
    assert client.post(f"/api/x/gps/devices/{did}/stolen", headers=tech, json={"stolen": True, "message": "Call 555"}).json()["stolen"]
    r = client.post("/api/pub/gps/report", headers={"X-Device-Token": tok}, json={}).json()
    assert r["lock"] and r["message"] == "Call 555" and r["interval"] < 60
    client.post(f"/api/x/gps/devices/{did}/stolen", headers=tech, json={"stolen": False})
    assert not client.post("/api/pub/gps/report", headers={"X-Device-Token": tok}, json={}).json()["lock"]
    # map tiles are allowed by the CSP only while the plugin is on
    assert _img_hosts(client.get("/plugin-assets/gps/track.js")) == ["tile.openstreetmap.org"]
    # the tracking page and its script are served only while the plugin is on
    assert client.get("/plugin-assets/gps/track.html").status_code == 200
    assert client.get("/plugin-assets/gps/track.js").status_code == 200
    assert client.get("/plugin-assets/gps/../../main.py").status_code in (400, 404)
    # plugin routes are not reachable once disabled
    client.put("/api/plugins/gps/enabled", headers=admin, json={"enabled": False})
    assert client.get("/api/x/gps/devices", headers=admin).status_code == 404
    assert client.post("/api/pub/gps/report", headers={"X-Device-Token": tok}, json={}).status_code == 404
    assert client.get("/plugin-assets/gps/track.html").status_code == 404
    assert _img_hosts(client.get("/")) == []


def test_theme_swapper_pack(client, admin):
    import json, pathlib
    root = pathlib.Path(__file__).resolve().parent.parent / "plugins" / "theme-swapper"
    m = json.loads((root / "plugin.json").read_text())
    fams = {}
    for t in m["themes"]:
        fams.setdefault(t["family"], set()).add(t["mode"])
    assert len(fams) == 15 and all(v == {"light", "dark"} for v in fams.values())
    css = (root / "themes.css").read_text()
    assert all(f"[data-theme={t['id']}]" in css for t in m["themes"])
    # the old plugin id still switches the pack on, and the light/dark preference is accepted
    client.put("/api/plugins/theme-swapper/enabled", headers=admin, json={"enabled": True})
    act = client.get("/api/plugins/active", headers=admin).json()
    th = [t for p in act if p["id"] == "theme-swapper" for t in p["themes"]]
    assert len(th) == 30 and th[0]["family"] and th[0]["mode"] in ("light", "dark")
    assert client.put("/api/auth/prefs", headers=admin, json={"theme": "ocean", "mode": "dark"}).status_code == 200
    assert client.put("/api/auth/prefs", headers=admin, json={"mode": "purple"}).status_code == 422
    client.put("/api/plugins/theme-swapper/enabled", headers=admin, json={"enabled": False})


def test_privilege_hint():
    from app import actions
    win, lin = {"os_family": "windows"}, {"os_family": "linux"}
    assert "LocalAccountTokenFilterPolicy" in actions.privilege_hint(win, "Access is denied. (Exception from HRESULT: 0x80070005)")
    assert "sudo" in actions.privilege_hint(lin, "sudo: a password is required")
    assert actions.privilege_hint(lin, "all good") == ""
    assert actions.ACTIONS["processes"]["root"] is False and actions.ACTIONS["install_updates"].get("root", True)


def test_mobile_self_enrolment(client, admin, tech):
    from app import security
    assert client.post("/api/enroll/mobile-link", headers=tech, json={"server": "http://10.0.0.5:8787"}).status_code == 403
    assert client.post("/api/enroll/mobile-link", headers=admin, json={"server": "http://10.0.0.5:8787/?x=1"}).status_code == 400
    link = client.post("/api/enroll/mobile-link", headers=admin, json={"server": "https://itc.example.com", "hours": 1}).json()
    assert link["url"].startswith("https://itc.example.com/mobile#mde_") and link["qr"].startswith("data:image/svg+xml")
    tok = link["url"].split("#")[1]
    security._fail.clear()
    assert client.post("/api/enroll/mobile", json={"token": "mde_wrong_wrong", "name": "x", "platform": "android"}).status_code == 403
    assert client.post("/api/enroll/mobile", json={"token": tok, "name": "Pat's <b>phone</b>", "platform": "windows"}).status_code == 422
    r = client.post("/api/enroll/mobile", json={"token": tok, "name": "Pat's <b>phone</b>", "platform": "android"})
    assert r.status_code == 200
    body = r.json()
    dev = client.get(f"/api/devices/{body['device_id']}", headers=admin).json()
    assert dev["os_family"] == "android" and "<" not in dev["name"] and dev["status"] == "online"
    c = client.post("/api/mobile/checkin", headers={"X-Device-Token": body["token"]}, json={"os_version": "14", "model": "Pixel 8", "manufacturer": ""})
    assert c.status_code == 200
    assert client.delete("/api/enroll/mobile-link", headers=admin).status_code == 200
    security._fail.clear()
    assert client.post("/api/enroll/mobile", json={"token": tok, "name": "late", "platform": "ios"}).status_code == 403
    # phone page, manifest and service worker are public static files
    assert "Connect this device" in client.get("/mobile").text
    m = client.get("/manifest.webmanifest")
    assert m.status_code == 200 and m.headers["content-type"].startswith("application/manifest+json")
    assert client.get("/sw.js").status_code == 200


def test_mobile_app_deployment(client, admin):
    import time
    from app import security
    ph = client.post("/api/devices", headers=admin, json={"name": "dep-phone", "address": "", "os_family": "android"}).json()["id"]
    tok = client.post(f"/api/devices/{ph}/mobile-token", headers=admin).json()["token"]
    hdr = {"X-Device-Token": tok}
    assert client.post("/api/packages", headers=admin, json={"name": "bad-play", "defs": {"android": {"type": "play", "name": "not a package"}}}).status_code in (400, 422)
    assert client.post("/api/packages", headers=admin, json={"name": "bad-ipa", "defs": {"ios": {"type": "ipa", "bundle_id": "com.x.y"}}}).status_code in (400, 422)
    p = client.post("/api/packages", headers=admin, json={"name": f"chat-{time.time_ns()}", "version": "1.2",
                    "defs": {"android": {"type": "play", "name": "com.example.chat"}, "ios": {"type": "appstore", "name": "618783545"}}})
    assert p.status_code == 200, p.text
    pid = p.json()["id"]
    d = client.post("/api/deployments", headers=admin, json={"package_id": pid, "device_ids": [ph], "action": "install"}).json()["id"]
    for _ in range(50):
        if client.get(f"/api/deployments/{d}", headers=admin).json()["status"] != "running":
            break
        time.sleep(.1)
    run = client.get(f"/api/deployments/{d}", headers=admin).json()["runs"][0]
    assert run["status"] == "success" and "Assigned" in run["output"]
    security._fail.clear()
    apps = client.get("/api/mobile/apps", headers=hdr).json()["apps"]
    assert apps and apps[0]["kind"] == "play"
    assert client.get("/api/mobile/apps").status_code == 401
    o = client.post(f"/api/mobile/apps/{apps[0]['id']}/open", headers=hdr).json()
    assert o["url"] == "https://play.google.com/store/apps/details?id=com.example.chat"
    assert "Opened on the device" in client.get(f"/api/deployments/{d}", headers=admin).json()["runs"][0]["output"]
    d2 = client.post("/api/deployments", headers=admin, json={"package_id": pid, "device_ids": [ph], "action": "uninstall"}).json()["id"]
    time.sleep(.5)
    assert client.get(f"/api/deployments/{d2}", headers=admin).json()["runs"][0]["status"] == "failed"


def test_software_actions(client, admin, tech):
    from app import actions, db
    from app.errors import UserError
    lx, win, mac = {"os_family": "linux"}, {"os_family": "windows"}, {"os_family": "macos"}
    assert "apt-get remove -y htop" in actions.software_command(lx, "htop", "uninstall")
    assert "--only-upgrade" in actions.software_command(lx, "htop", "update")
    for bad in ("htop; rm -rf /", "$(id)", "a b"):
        try:
            actions.software_command(lx, bad, "uninstall")
            assert False, bad
        except UserError:
            pass
    assert "brew" in actions.software_command(mac, "brew:wget", "uninstall")
    assert "rm -rf" in actions.software_command(mac, "Slack", "uninstall") and "/Applications/Slack.app" in actions.software_command(mac, "Slack", "uninstall")
    try:
        actions.software_command(mac, "../../etc", "uninstall"); assert False
    except UserError:
        pass
    w = actions.software_command(win, "Bob's App", "uninstall")
    assert "Bob''s App" in w and "msiexec.exe" in w
    assert "winget upgrade --exact" in actions.software_command(win, "Git", "update")
    # endpoint: admin only, and only for software that was inventoried
    d = client.post("/api/devices", headers=admin, json={"name": "sw-lx", "address": "10.77.12.50", "os_family": "linux"}).json()["id"]
    assert client.post(f"/api/devices/{d}/software/action", headers=tech, json={"name": "htop", "action": "uninstall"}).status_code == 403
    assert client.post(f"/api/devices/{d}/software/action", headers=admin, json={"name": "htop", "action": "uninstall"}).status_code == 404
    assert client.post(f"/api/devices/{d}/software/action", headers=admin, json={"name": "htop", "action": "explode"}).status_code == 422
    db.insert("software", device_id=d, name="htop", version="3.0")
    db.insert("findings", device_id=d, kind="vuln", ref="CVE-1", title="t", severity="high", package="htop", installed="3.0", fixed="3.2", status="open")
    row = [r for r in client.get(f"/api/devices/{d}/software", headers=admin).json() if r["name"] == "htop"][0]
    assert row["fix"] == "3.2"
