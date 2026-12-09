import os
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
    p = client.post("/api/docs/pages", headers=admin, json={"space_id": sid, "title": "A", "editor": "html", "body": "x"}).json()["id"]
    cur = client.get(f"/api/docs/pages/{p}", headers=admin).json()
    body = {"title": "A", "body": "v2", "editor": "html", "blocks": None, "tags": "", "parent_id": None, "base_version": cur["version"]}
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
    for pid in ("theme-swapper", "hello-page", "python-audit-log", "alert-tickets"):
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


def test_places_lookup_is_offline_and_names_the_city():
    import importlib.util
    spec = importlib.util.spec_from_file_location("gps_places_t", __import__("pathlib").Path(__file__).resolve().parents[1] / "plugins" / "gps" / "places.py")
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    assert m.lookup(51.5072, -0.1276)["text"] == "London, England, United Kingdom"
    assert m.lookup(37.77, -122.42)["text"].endswith("California, United States")
    assert m.lookup(0, -30) is None  # open ocean


def test_old_doc_editors_become_markdown(client, admin):
    from app import db, routes_docs
    sp = client.post("/api/docs/spaces", headers=admin, json={"name": "mig", "slug": "mig"}).json()["id"]
    pid = db.run("INSERT INTO doc_pages(space_id,title,body,editor,created,updated) VALUES(?,?,?,?,?,?)", (sp, "d", "graph TD\nA-->B", "diagram", 1, 1))
    routes_docs.migrate_editors()
    row = db.one("SELECT body, editor FROM doc_pages WHERE title='d' AND space_id=?", (sp,))
    assert row["editor"] == "markdown" and row["body"].startswith("```mermaid")


def test_enrolment_urls_and_enrol(client, admin, viewer):
    assert client.get("/api/enroll/urls", headers=viewer).status_code == 403
    r = client.get("/api/enroll/urls", headers={**admin, "Host": "evil.example:1"}).json()
    assert "evil.example" not in json.dumps(r) and r["urls"][0] == r["base"] and "listens_on_loopback" in r  # links never come from the Host header
    body = {"host": "127.0.0.1", "port": 8787, "session_hours": 8, "workers": 1}
    assert client.put("/api/settings/server", headers=admin, json={**body, "public_url": "https://itc.example.com/"}).status_code == 200
    assert client.get("/api/server/base", headers=viewer).json()["base"] == "https://itc.example.com"
    assert client.get("/api/enroll/urls", headers=admin).json()["urls"][0] == "https://itc.example.com"
    assert client.put("/api/settings/server", headers=admin, json={**body, "public_url": "javascript:x"}).status_code == 400
    client.put("/api/settings/server", headers=admin, json={**body, "public_url": ""})
    tok = client.post("/api/enroll/token", headers=admin).json()["token"]
    assert client.post("/api/enroll", json={"token": "wrong", "name": "x", "os_family": "linux"}).status_code == 403
    assert tok.startswith("enr_")


def test_winrm_failure_is_reported_as_connect_error_with_a_hint(monkeypatch):
    """An SSL failure on an already-open session is reported as a ConnectError with a hint (never an AttributeError)."""
    import requests
    from app import connectors, network, wake
    monkeypatch.setattr(wake, "ensure_awake", lambda d, ports, wait=75.0: True)
    monkeypatch.setattr(network, "_open_ports", lambda ip, ports, t: [5986])
    monkeypatch.setattr(network, "fetch_peer_cert", lambda h, p, t=8.0: b"cert-1")
    dev = {"address": "10.9.9.9", "protocol": "winrm-https", "port": None, "os_family": "windows"}
    c = connectors.WinRMConnector(dev, {"username": "u", "password": "p"})

    class Boom:
        def run_ps(self, script):
            raise requests.exceptions.SSLError("CERTIFICATE_VERIFY_FAILED self-signed certificate")
    c.sess = Boom()
    with pytest.raises(connectors.ConnectError) as ei:
        c.run("whoami")
    assert "self-signed" in str(ei.value) and "enrolment command" in str(ei.value)


def test_winrm_self_signed_certificate_is_pinned_automatically(monkeypatch):
    import hashlib
    from app import connectors, db, network, wake
    monkeypatch.setattr(wake, "ensure_awake", lambda d, ports, wait=75.0: True)
    monkeypatch.setattr(network, "_open_ports", lambda ip, ports, t: [5986])
    certs = {"v": b"cert-1"}
    monkeypatch.setattr(network, "fetch_peer_cert", lambda h, p, t=8.0: certs["v"])
    monkeypatch.setattr(network, "chains_to_trusted_ca", lambda h, p, t=8.0: False)
    did = db.insert("devices", name="Student1", address="10.9.9.10", os_family="windows", protocol="winrm-https", created=1.0)
    dev = db.one("SELECT * FROM devices WHERE id=?", (did,))
    connectors.WinRMConnector(dev, {"username": "u", "password": "p"})          # first connect: no error, certificate pinned
    assert db.one("SELECT tls_pin FROM devices WHERE id=?", (did,))["tls_pin"] == hashlib.sha256(b"cert-1").hexdigest()
    dev = db.one("SELECT * FROM devices WHERE id=?", (did,))
    connectors.WinRMConnector(dev, {"username": "u", "password": "p"})          # same certificate: fine
    certs["v"] = b"cert-2"                                                      # swapped certificate: refused
    dev = db.one("SELECT * FROM devices WHERE id=?", (did,))
    with pytest.raises(connectors.ConnectError, match="changed"):
        connectors.WinRMConnector(dev, {"username": "u", "password": "p"})
    monkeypatch.setattr(network, "chains_to_trusted_ca", lambda h, p, t=8.0: True)   # ...unless it now chains to a trusted CA
    connectors.WinRMConnector(dev, {"username": "u", "password": "p"})
    assert db.one("SELECT tls_pin FROM devices WHERE id=?", (did,))["tls_pin"] == hashlib.sha256(b"cert-2").hexdigest()


def test_enrolment_refreshes_trust_for_known_devices(client, admin, monkeypatch):
    from app import ops
    monkeypatch.setattr(ops, "submit", lambda *a, **k: None)   # no background scan during this test
    tok = client.post("/api/enroll/token", headers=admin).json()["token"]
    fp1, fp2 = "a" * 64, "b" * 64
    body = {"token": tok, "name": "Lab-PC-7", "os_family": "windows", "tls_sha256": fp1, "winrm_port": 5986}
    from fastapi.testclient import TestClient
    from app.main import app
    ip = TestClient(app, client=("10.20.30.40", 50000))                          # enrolment needs an IPv4 source address
    r = ip.post("/api/enroll", json=body); assert r.status_code == 200 and r.json()["created"] and r.json()["trust_refreshed"]
    dev = [d for d in client.get("/api/devices", headers=admin).json() if d["name"] == "Lab-PC-7"][0]
    assert dev["tls_pin"] == fp1 and dev["protocol"] == "winrm-https"
    r = ip.post("/api/enroll", json={**body, "tls_sha256": fp2}); assert not r.json()["created"]       # re-enrol replaces the old pin
    dev = [d for d in client.get("/api/devices", headers=admin).json() if d["name"] == "Lab-PC-7"][0]
    assert dev["tls_pin"] == fp2
    assert ip.post("/api/enroll", json={**body, "tls_sha256": "zz"}).status_code == 422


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
    assert rep["command"].startswith("irm ") and rep["command"].endswith("|iex") and rep["token"] not in rep["command"] and len(rep["command"]) < 90 and not rep["pushed"]
    security._fail.clear()
    assert client.get("/api/pub/gps/install/AAAAAAAAAA").status_code == 404
    code = rep["command"].split("/")[-1].split("|")[0]
    inst = client.get(f"/api/pub/gps/install/{code}")
    assert inst.status_code == 200 and "Register-ScheduledTask" in inst.text and "lfsvc" in inst.text and rep["token"] not in inst.text
    assert "Unregister-ScheduledTask" in inst.text and "wscript.exe" in inst.text  # earlier copies are removed first; the task runs hidden
    assert client.get(f"/api/pub/gps/install/{code}").status_code == 404  # a code works once
    assert "Remove-Item" in client.get("/api/pub/gps/uninstall/windows").text
    import base64, re as _re
    payload = _re.search(r"FromBase64String\('([^']+)'\)", inst.text).group(1)
    assert rep["token"] in base64.b64decode(payload).decode() and "LockWorkStation" in base64.b64decode(payload).decode()
    lx = client.post("/api/devices", headers=admin, json={"name": "gps-lx", "address": "10.77.12.36", "os_family": "linux"}).json()["id"]
    lt = client.post(f"/api/x/gps/devices/{lx}/reporter", headers=admin, json={"server": "https://itc.example.com"}).json()
    assert lt["command"].startswith("curl ") and lt["command"].endswith("|sudo sh")
    lx_script = client.get("/api/pub/gps/install/" + lt["command"].split("/")[-1].split("|")[0]).text
    assert "geoclue" in lx_script and "pkill -f" in lx_script
    assert "mkdir" in base64.b64decode(_re.search(r"echo '([A-Za-z0-9+/=]+)' \| base64 -d", lx_script).group(1)).decode()  # the reporter takes a lock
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
    assert client.post("/api/pub/gps/report", headers={"X-Device-Token": tok}, json={}).status_code == 410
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


def test_custom_roles_grant_only_what_is_ticked(client, admin, tech):
    from app import security
    r = client.get("/api/roles", headers=admin).json()
    assert {x["name"] for x in r["roles"]} >= {"viewer", "technician", "admin"} and any(p["id"] == "devices.manage" for p in r["privileges"])
    assert client.get("/api/roles", headers=tech).status_code == 403
    assert client.post("/api/roles", headers=admin, json={"name": "admin", "privs": []}).status_code == 409
    assert client.post("/api/roles", headers=admin, json={"name": "x1", "privs": ["nope"]}).status_code == 400
    rid = client.post("/api/roles", headers=admin, json={"name": "helpdesk-only", "description": "tickets", "privs": ["helpdesk.manage", "kb.edit"]}).json()["id"]
    assert client.post("/api/users", headers=admin, json={"username": "hdesk", "password": "Correct-Horse-9!", "role": "helpdesk-only"}).status_code == 200
    assert client.post("/api/users", headers=admin, json={"username": "ghost", "password": "Correct-Horse-9!", "role": "nosuch"}).status_code == 400
    security._fail.clear()
    tok = client.post("/api/auth/login", json={"username": "hdesk", "password": "Correct-Horse-9!"}).json()["token"]
    h = {"Authorization": f"Bearer {tok}"}
    me = client.get("/api/auth/me", headers=h).json()
    assert me["role"] == "helpdesk-only" and "helpdesk.manage" in me["privs"] and me["level"] == 1
    assert client.get("/api/devices", headers=h).status_code == 200  # read access is the baseline
    assert client.post("/api/tickets", headers=h, json={"title": "t", "description": "d"}).status_code in (200, 201)
    assert client.post("/api/devices", headers=h, json={"name": "n", "address": "10.9.9.9", "os_family": "linux"}).status_code == 403
    assert client.get("/api/users", headers=h).status_code == 403
    assert client.post("/api/roles", headers=h, json={"name": "evil", "privs": []}).status_code == 403
    assert client.delete(f"/api/roles/{rid}", headers=admin).status_code == 409  # still in use
    assert client.put(f"/api/roles/{rid}", headers=admin, json={"name": "helpdesk-only", "privs": ["helpdesk.manage", "devices.manage"]}).status_code == 200
    assert client.post("/api/devices", headers=h, json={"name": "n", "address": "10.9.9.9", "os_family": "linux"}).status_code in (200, 201, 400, 409)  # allowed now: it got past authorisation


def test_workflow_manual_run_with_approval(client, admin, tech):
    import time
    meta = client.get("/api/workflows/meta", headers=tech).json()
    assert "approval" in meta["steps"] and "device.offline" in meta["events"]
    assert client.post("/api/workflows", headers=tech, json={"name": "x", "steps": [{"type": "notify", "message": "m"}]}).status_code == 403
    assert client.post("/api/workflows", headers=admin, json={"name": "bad", "steps": []}).status_code in (400, 422)
    wid = client.post("/api/workflows", headers=admin, json={"name": "Patch window", "trigger": "manual", "steps": [
        {"type": "notify", "message": "starting"}, {"type": "approval", "message": "Go ahead?"},
        {"type": "ticket", "title": "Patched", "priority": "low"}]}).json()["id"]
    rid = client.post(f"/api/workflows/{wid}/run", headers=tech).json()["run_id"]
    for _ in range(50):
        run = client.get(f"/api/workflows/runs/{rid}", headers=tech).json()
        if run["status"] == "waiting":
            break
        time.sleep(0.1)
    assert run["status"] == "waiting" and run["waiting_for"] == "Go ahead?"
    st = json.loads(run["steps_state"])                                   # live per-step status, like GitHub Actions jobs
    assert [x["status"] for x in st] == ["success", "waiting", "pending"] and "starting" not in st[2]["log"]
    assert any("notification sent" in l for l in st[0]["log"])
    assert client.post(f"/api/workflows/{wid}/run", headers=tech).status_code == 400  # one run at a time
    assert client.post(f"/api/workflows/runs/{rid}/approve", headers=tech, json={"note": "ok"}).status_code == 200
    for _ in range(50):
        run = client.get(f"/api/workflows/runs/{rid}", headers=tech).json()
        if run["status"] == "done":
            break
        time.sleep(0.1)
    assert run["status"] == "done" and "ticket #" in run["log"] and "Approved by" in run["log"]
    assert [x["status"] for x in json.loads(run["steps_state"])] == ["success", "success", "success"]
    # a run can be rejected, and a workflow is checked against what its author may do
    rid2 = client.post(f"/api/workflows/{wid}/run", headers=tech).json()["run_id"]
    for _ in range(50):
        if client.get(f"/api/workflows/runs/{rid2}", headers=tech).json()["status"] == "waiting":
            break
        time.sleep(0.1)
    assert client.post(f"/api/workflows/runs/{rid2}/reject", headers=tech, json={}).status_code == 200
    assert client.get(f"/api/workflows/runs/{rid2}", headers=tech).json()["status"] == "rejected"
    assert [x["status"] for x in json.loads(client.get(f"/api/workflows/runs/{rid2}", headers=tech).json()["steps_state"])] == ["success", "failure", "skipped"]
    # clearing history: technicians cannot, admins can; running/waiting runs are never removed
    assert client.delete("/api/workflows/runs", headers=tech).status_code == 403
    rid3 = client.post(f"/api/workflows/runs/{rid2}/rerun", headers=tech).json()["run_id"]
    for _ in range(50):
        if client.get(f"/api/workflows/runs/{rid3}", headers=tech).json()["status"] == "waiting":
            break
        time.sleep(0.1)
    assert client.delete(f"/api/workflows/runs/{rid3}", headers=admin).status_code == 400      # still waiting
    n = client.delete("/api/workflows/runs", headers=admin).json()["removed"]
    assert n >= 2 and client.get(f"/api/workflows/runs/{rid2}", headers=tech).status_code == 404
    assert client.get(f"/api/workflows/runs/{rid3}", headers=tech).status_code == 200            # the waiting one stayed
    client.post(f"/api/workflows/runs/{rid3}/cancel", headers=tech)
    assert client.delete(f"/api/workflows/runs/{rid3}", headers=admin).status_code == 200
    rid_role = client.post("/api/roles", headers=admin, json={"name": "wf-author", "privs": ["workflows.manage"]}).json()["id"]
    client.post("/api/users", headers=admin, json={"username": "wfa", "password": "Correct-Horse-9!", "role": "wf-author"})
    from app import security
    security._fail.clear()
    h = {"Authorization": "Bearer " + client.post("/api/auth/login", json={"username": "wfa", "password": "Correct-Horse-9!"}).json()["token"]}
    r = client.post("/api/workflows", headers=h, json={"name": "esc", "steps": [{"type": "ticket", "title": "t"}]})
    assert r.status_code == 400 and "privilege" in r.json()["detail"].lower()


class _FakeAD:
    """Stands in for an ldap3 connection: records writes and answers the few searches the AD code makes."""
    def __init__(self, existing=None):
        self.calls, self.tls_started, self.result, self.existing = [], True, {"description": "x", "message": ""}, existing or {}
        self.extend = type("E", (), {"microsoft": self})()

    def add(self, dn, cls, attrs):
        self.calls.append(("add", dn, attrs)); return True

    def modify(self, dn, mods):
        self.calls.append(("modify", dn, mods)); return True

    def delete(self, dn):
        self.calls.append(("delete", dn)); return True

    def modify_password(self, dn, pw):
        self.calls.append(("password", dn)); return True

    def unbind(self):
        pass


def test_active_directory_create_update_delete(client, admin, tech, monkeypatch):
    from app import ad
    fake = _FakeAD()
    monkeypatch.setattr(ad, "connect", lambda: fake)
    monkeypatch.setattr(ad, "get_config", lambda: {"base_dn": "DC=corp,DC=example,DC=com", "use_ssl": True, "bind_user": "svc-itc@corp.example.com"})
    found = {}
    monkeypatch.setattr(ad, "_search", lambda c, flt, attrs, limit=500, base=None: found.get(flt.split("=", 1)[0] + str(bool(base)), found.get("any", [])))

    body = {"sam": "jdoe", "password": "Correct-Horse-9!", "first": "Jane", "last": "Doe", "mail": "j@corp.example.com"}
    assert client.post("/api/ad/users", headers=tech, json=body).status_code == 403            # technicians may not create accounts
    r = client.post("/api/ad/users", headers=admin, json=body)
    assert r.status_code == 200, r.text
    kinds = [c[0] for c in fake.calls]
    assert kinds == ["add", "password", "modify", "modify"]                                    # add disabled -> password -> enable -> must change
    assert fake.calls[0][1] == "CN=Jane Doe,CN=Users,DC=corp,DC=example,DC=com" and fake.calls[0][2]["userPrincipalName"] == "jdoe@corp.example.com"
    assert "Correct-Horse-9!" not in json.dumps(client.get("/api/audit", headers=admin).json())  # password never reaches the audit log

    assert client.post("/api/ad/users", headers=admin, json={**body, "sam": "bad name!"}).status_code == 400
    assert client.post("/api/ad/users", headers=admin, json={**body, "password": "short"}).status_code == 422
    assert client.post("/api/ad/users", headers=admin, json={**body, "sam": "x1", "ou": "OU=Evil,DC=other,DC=com"}).status_code == 400   # outside base DN

    # a failed password step must not leave an account behind
    fake.calls.clear(); fake.modify_password = lambda dn, pw: False
    assert client.post("/api/ad/users", headers=admin, json={**body, "sam": "jdoe2"}).status_code == 502
    assert fake.calls[-1][0] == "delete"
    fake.modify_password = lambda dn, pw: True

    # update / delete: protected and privileged accounts are refused
    found["any"] = [{"dn": "CN=Jane Doe,CN=Users,DC=corp,DC=example,DC=com", "attributes": {"sAMAccountName": "jdoe", "userAccountControl": 512}}]
    fake.calls.clear()
    assert client.patch("/api/ad/users/jdoe", headers=admin, json={"title": "Engineer", "department": ""}).status_code == 200
    assert fake.calls[0][0] == "modify" and "title" in fake.calls[0][2]
    assert client.patch("/api/ad/users/jdoe", headers=admin, json={}).status_code == 400
    assert client.patch("/api/ad/users/jdoe", headers=tech, json={"title": "x"}).status_code == 403
    assert client.delete("/api/ad/users/jdoe", headers=admin).status_code == 200 and fake.calls[-1][0] == "delete"
    assert client.delete("/api/ad/users/Administrator", headers=admin).status_code == 400
    assert client.delete("/api/ad/users/svc-itc", headers=admin).status_code == 400          # the account ITCenteral binds with
    found["any"] = [{"dn": "CN=Boss,CN=Users,DC=corp,DC=example,DC=com", "attributes": {"sAMAccountName": "boss", "adminCount": 1}}]
    assert client.delete("/api/ad/users/boss", headers=admin).status_code == 400

    # groups
    found.clear(); fake.calls.clear()
    assert client.post("/api/ad/groups", headers=admin, json={"name": "Helpdesk Team", "description": "Tier 1", "scope": "global"}).status_code == 200
    assert fake.calls[0][2]["groupType"] == -2147483646
    assert client.post("/api/ad/groups", headers=admin, json={"name": "Domain Admins"}).status_code == 400
    assert client.post("/api/ad/groups", headers=admin, json={"name": "a=b,c"}).status_code == 400
    gdn = "CN=Helpdesk Team,CN=Users,DC=corp,DC=example,DC=com"
    found["any"] = [{"dn": gdn, "attributes": {"cn": "Helpdesk Team"}}]
    assert client.patch("/api/ad/groups", headers=admin, json={"dn": gdn, "description": "Tier 1 & 2"}).status_code == 200
    assert client.delete("/api/ad/groups", headers=admin, params={"dn": gdn}).status_code == 200
    assert client.delete("/api/ad/groups", headers=admin, params={"dn": "CN=x,DC=evil,DC=com"}).status_code == 400
    found["any"] = [{"dn": gdn, "attributes": {"cn": "Domain Admins"}}]
    assert client.delete("/api/ad/groups", headers=admin, params={"dn": gdn}).status_code == 400
    found["any"] = [{"dn": gdn, "attributes": {"cn": "Ops", "objectSid": "S-1-5-21-1-2-3-512"}}]
    assert client.delete("/api/ad/groups", headers=admin, params={"dn": gdn}).status_code == 400   # well-known RID < 1000


def test_tls_generate_replaces_existing_files(tmp_path, monkeypatch):
    from app import tlsgen
    monkeypatch.setattr(tlsgen, "TLS_DIR", tmp_path / "tls")
    (tmp_path / "tls").mkdir()
    (tmp_path / "tls" / "itcenteral-20200101-000000.crt").write_text("old")
    a = tlsgen.generate(["localhost", "10.0.0.5"])
    b = tlsgen.generate(["localhost", "10.0.0.5"])                     # second run must not fail because the files already exist
    assert a["tls_cert"] == b["tls_cert"] and a["sha256"] != b["sha256"]
    assert sorted(p.name for p in (tmp_path / "tls").iterdir()) == ["itcenteral.crt", "itcenteral.key"]
    if os.name != "nt":  # Windows does not use POSIX permission bits
        assert (tmp_path / "tls" / "itcenteral.key").stat().st_mode & 0o077 == 0


def test_gps_reporter_removes_itself_when_plugin_is_off(client, admin):
    client.put("/api/plugins/gps/enabled", headers=admin, json={"enabled": False})
    r = client.post("/api/pub/gps/report", headers={"X-Device-Token": "gpt_" + "a" * 40}, json={})
    assert r.status_code == 410
    import sys; sys.path.insert(0, "plugins/gps"); import reporter
    for o in ("windows", "linux", "macos"):
        txt = reporter.build(o, "https://x.example:8787", "gpt_" + "b" * 40)
        import base64, re
        m = re.search(r"'([A-Za-z0-9+/=]{200,})'", txt)
        body = base64.b64decode(m.group(1)).decode() if m else txt
        assert "410" in body


def test_discovery_finds_open_ports_concurrently_and_firewalled_hosts_via_arp(monkeypatch):
    import socket, time
    from app import network
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen()
    port = srv.getsockname()[1]
    t = time.time()
    assert network._open_ports("127.0.0.1", [port, 1, 2, 3], 0.8) == [port]
    assert time.time() - t < 1.0
    srv.close()
    monkeypatch.setattr(network, "PROBE_PORTS", [1])
    monkeypatch.setattr(network, "neighbors", lambda: {"127.0.0.2": "aa:bb:cc:dd:ee:ff"})   # answers ARP but every port is closed/filtered
    monkeypatch.setattr(network, "ping", lambda ip, t=1.0: ip == "127.0.0.3")
    monkeypatch.setattr(network.names, "local_ip_macs", lambda: {})
    found = {r["address"]: r for r in network.discover("127.0.0.0/29", timeout=0.2)}
    assert found["127.0.0.2"]["via"] == "arp" and found["127.0.0.2"]["mac"] == "aa:bb:cc:dd:ee:ff"
    assert found["127.0.0.3"]["via"] == "ping"


def test_plugin_and_theme_language_packs_merge_under_core(client, admin, tmp_path, monkeypatch):
    from app import plugins
    r = client.get("/lang/es.json"); assert r.status_code == 200
    core = r.json()["strings"]
    assert "Marcar como robado" not in core.values()                                  # GPS plugin is off: its pack is not served
    client.put("/api/plugins/gps/enabled", headers=admin, json={"enabled": True})
    merged = client.get("/lang/es.json").json()["strings"]
    assert merged["Mark stolen"] == "Marcar como robado"                              # enabled plugin adds its strings
    listing = client.get("/api/plugins", headers=admin).json()
    listing = listing.get("plugins", listing) if isinstance(listing, dict) else listing
    assert "es" in [p for p in listing if p["id"] == "gps"][0]["languages"]
    key = next(iter(core))
    evil = tmp_path / "evil" / "lang"; evil.mkdir(parents=True)                       # a plugin can never re-word a core string
    (evil / "es.json").write_text(json.dumps({"strings": {key: "HIJACK", "Only mine": "Solo mío"}}))
    (tmp_path / "evil" / "plugin.json").write_text(json.dumps({"id": "evil", "name": "x", "version": "1"}))
    monkeypatch.setattr(plugins, "PLUGIN_DIR", tmp_path)
    client.put("/api/plugins/evil/enabled", headers=admin, json={"enabled": True})
    m2 = client.get("/lang/es.json").json()["strings"]
    assert m2[key] == core[key] and m2.get("Only mine") == "Solo mío"
    client.put("/api/plugins/evil/enabled", headers=admin, json={"enabled": False})
    client.put("/api/plugins/gps/enabled", headers=admin, json={"enabled": False})


def test_wake_on_lan_and_long_script_upload(monkeypatch):
    import base64
    from app import connectors, network, wake
    assert wake.magic_packet("aa:bb:cc:dd:ee:ff") == b"\xff" * 6 + bytes.fromhex("aabbccddeeff") * 16
    with pytest.raises(ValueError):
        wake.magic_packet("nope")
    # asleep: the first probes fail, a magic packet goes out, then the port answers
    seq = iter([False, False, True, True])
    sent = []
    monkeypatch.setattr(wake, "port_up", lambda a, p, t=1.5: next(seq, True))
    monkeypatch.setattr(wake, "send", lambda mac, addr=None: sent.append(mac) or 1)
    monkeypatch.setattr(wake, "mac_for", lambda d: "aa:bb:cc:dd:ee:ff")
    monkeypatch.setattr(wake.time, "sleep", lambda s: None)
    assert wake.ensure_awake({"address": "10.0.0.9", "name": "pc"}, [5986]) is True and sent == ["aa:bb:cc:dd:ee:ff"]
    # a long script is uploaded in small pieces and run from a file, never as one oversized command line
    monkeypatch.setattr(wake, "ensure_awake", lambda d, ports, wait=75.0: True)
    monkeypatch.setattr(network, "_open_ports", lambda ip, ports, t: [5985])
    c = connectors.WinRMConnector({"address": "10.0.0.9", "protocol": "winrm", "port": None, "os_family": "windows"}, {"username": "u", "password": "p"})
    cmds = []

    class R:
        status_code, std_out, std_err = 0, b"ok", b""

    class S:
        def run_ps(self, cmd):
            cmds.append(cmd); return R()
    c.sess = S()
    big = "Write-Output 'x'\n" * 600
    assert c.run(big).out == "ok"
    assert max(len(x) for x in cmds) < 2200 and len(cmds) > 4
    chunks = "".join(x.split("', ")[0].split("'")[-1] if "AppendAllText" in x else "" for x in cmds)
    chunks = "".join(x[x.index("b64\", '") + 7:x.rindex("')")] for x in cmds if "AppendAllText" in x)
    assert base64.b64decode(chunks).decode() == big


def test_workflow_schedule_days_and_time():
    import time as _t
    from app import workflows
    now = _t.time()
    lt = _t.localtime(now)
    w = {"schedule_days": "", "schedule_time": "", "schedule_minutes": 60, "last_run": 0}
    assert workflows.schedule_due(w, now)
    w["schedule_days"] = str((lt.tm_wday + 1) % 7)
    assert not workflows.schedule_due(w, now)  # wrong weekday
    w["schedule_days"] = str(lt.tm_wday)
    w["schedule_time"] = "23:59" if (lt.tm_hour, lt.tm_min) < (23, 59) else "00:00"
    assert workflows.schedule_due(w, now) == ((lt.tm_hour, lt.tm_min) >= (int(w["schedule_time"][:2]), int(w["schedule_time"][3:])))
    w["schedule_time"] = "00:00"; w["last_run"] = 0
    assert workflows.schedule_due(w, now)
    w["last_run"] = now
    assert not workflows.schedule_due(w, now)  # already ran today


def test_workflow_schedule_saved_via_api(client, admin):
    body = {"name": "Weekday nine", "trigger": "schedule", "schedule_days": [0, 2, 4], "schedule_time": "09:00",
            "steps": [{"type": "notify", "message": "hi"}]}
    r = client.post("/api/workflows", headers=admin, json=body)
    assert r.status_code == 200, r.text
    row = [w for w in client.get("/api/workflows", headers=admin).json() if w["name"] == "Weekday nine"][0]
    assert row["schedule_days"] == "0,2,4" and row["schedule_time"] == "09:00"
    bad = client.post("/api/workflows", headers=admin, json={**body, "name": "bad time", "schedule_time": "25:00"})
    assert bad.status_code == 400


def test_server_backups_policy_and_verify(client, admin, tmp_path, monkeypatch):
    from app import osbackup
    monkeypatch.setattr(osbackup, "SYSTEM", "Linux")
    def fake_image(dest, stem, target, keep, skip, log):
        f = dest / f"{stem}-os.txt"
        f.write_text("image")
        return f
    monkeypatch.setattr(osbackup, "capture_image", fake_image)
    d = tmp_path / "bk"
    pol = {"enabled": True, "interval_hours": 24, "local_dir": str(d), "keep_last": 2, "keep_days": 0, "scope": "full", "items": [], "passphrase": ""}
    assert client.put("/api/server/backups/policy", headers=admin, json=pol).status_code == 400  # a full backup holds the keys: needs a passphrase
    pol["passphrase"] = "long enough phrase"
    r = client.put("/api/server/backups/policy", headers=admin, json=pol)
    assert r.status_code == 200 and r.json()["passphrase_set"] and "passphrase" not in r.json()
    import time as _t
    for i in range(3):
        b = client.post("/api/server/backups/run", headers=admin)
        assert b.status_code == 200, b.text
        tid = b.json()["task_id"]  # a full-server backup (with the operating system) runs as a background task
        for _ in range(100):
            t = [x for x in client.get("/api/tasks", headers=admin).json() if x["id"] == tid]
            if t and t[0]["status"] in ("done", "failed"):
                break
            _t.sleep(0.1)
        assert t[0]["status"] == "done", t
        _t.sleep(1.1)
    allf = client.get("/api/server/backups", headers=admin).json()["items"]
    items = [i for i in allf if i["kind"] == "data"]
    assert len(items) == 2 and all(i["sealed"] for i in items)  # the oldest set expired, data and OS file together
    assert len([i for i in allf if i["kind"] == "os"]) == 2
    v = client.post(f"/api/server/backups/{items[0]['name']}/verify", headers=admin, json={})
    assert v.status_code == 200 and v.json()["ok"] and v.json()["has_keys"]
    assert client.post(f"/api/server/backups/{items[0]['name']}/verify", headers=admin, json={"passphrase": "wrong wrong"}).status_code == 400
    assert client.get("/api/server/backups/../../etc/passwd", headers=admin).status_code in (400, 404)
    assert client.delete(f"/api/server/backups/{items[1]['name']}", headers=admin).status_code == 200
    assert client.get("/api/server/health", headers=admin).json()["db_bytes"] > 0
    assert client.get("/api/server/uptime", headers=admin).json()["items"]  # the server's own start is logged


def test_backup_expiry_rules():
    import time as _t
    from app import serverops
    now = _t.time()
    items = [(f"n{i}", now - i * 86400 - 60) for i in range(6)]  # a minute past each day boundary: no clock-resolution flakiness
    assert serverops._expire(items, {"keep_last": 2, "keep_days": 0}) == ["n2", "n3", "n4", "n5"]
    assert serverops._expire(items, {"keep_last": 0, "keep_days": 3}) == ["n3", "n4", "n5"]
    assert serverops._expire(items, {"keep_last": 1, "keep_days": 3}) == ["n3", "n4", "n5"]


def test_terminal_and_cert_endpoints(client, admin, tech, monkeypatch):
    from app import actions, connectors, db
    did = db.insert("devices", name="termbox", address="10.9.9.9", os_family="linux", protocol="ssh", status="online")
    wid = db.insert("devices", name="winbox", address="10.9.9.8", os_family="windows", protocol="winrm", status="online")
    monkeypatch.setattr(actions, "run_script", lambda d, s, timeout=300: connectors.Result(0, "hello from " + d["name"], ""))
    assert client.post("/api/terminal/run", headers=tech, json={"command": "id", "device_ids": [did], "os_family": "linux"}).status_code == 403
    r = client.post("/api/terminal/run", headers=admin, json={"command": "id", "device_ids": [did, wid], "os_family": "linux"})
    assert r.status_code == 200, r.text
    import time as _t
    for _ in range(50):
        j = client.get("/api/terminal/jobs/" + r.json()["job"], headers=admin).json()
        if j["finished"]:
            break
        _t.sleep(0.1)
    assert j["results"][str(did)]["output"] == "hello from termbox"
    assert j["results"][str(wid)]["status"] == "skipped"
    c = client.get("/api/certs", headers=tech)
    assert c.status_code == 200 and any(i["id"] == did for i in c.json()["items"])


def test_backup_custom_scope_days_and_restore(client, admin, tmp_path, monkeypatch):
    import time as _t
    from app import config, serverops
    d = tmp_path / "bk2"
    base = {"enabled": True, "local_dir": str(d), "keep_last": 5, "keep_days": 0, "passphrase": ""}
    assert client.put("/api/server/backups/policy", headers=admin, json={**base, "scope": "custom", "items": []}).status_code == 400
    r = client.put("/api/server/backups/policy", headers=admin, json={**base, "scope": "custom", "items": ["database", "config"], "days": [0, 2], "time": "03:30"})
    assert r.status_code == 200 and r.json()["days"] == [0, 2] and r.json()["time"] == "03:30"
    # weekday + time scheduling
    p = serverops.policy()
    lt = _t.localtime()
    p["last_run"] = 0
    p["days"] = [(lt.tm_wday + 1) % 7]
    assert not serverops.backup_due(p=p)  # not today
    p["days"], p["time"] = [lt.tm_wday], "00:00"
    assert serverops.backup_due(p=p)
    p["last_run"] = _t.time()
    assert not serverops.backup_due(p=p)  # already ran today
    b = client.post("/api/server/backups/run", headers=admin).json()
    assert b["items"] == ["database", "config"]
    v = client.post(f"/api/server/backups/{b['name']}/verify", headers=admin, json={}).json()
    assert v["ok"] and v["items"] == ["database", "config"] and v["scope"] == "custom"
    # chunked sealing round-trips
    src = tmp_path / "big.bin"
    src.write_bytes(b"x" * (serverops.CHUNK + 1234))
    sealed, plain = tmp_path / "big.sealed", tmp_path / "big.out"
    serverops._seal_file(src, sealed, "pass phrase 1")
    serverops._unseal_file(sealed, plain, "pass phrase 1")
    assert plain.read_bytes() == src.read_bytes()
    import pytest as _p
    with _p.raises(Exception):
        serverops._unseal_file(sealed, plain, "wrong")
    # staged restore is applied at start-up with the replaced file kept
    dd = tmp_path / "data"
    (dd / serverops.PENDING).mkdir(parents=True)
    (dd / serverops.PENDING / "config.json").write_text('{"new": 1}')
    (dd / serverops.PENDING / "ITEMS.json").write_text('["config"]')
    (dd / "config.json").write_text('{"old": 1}')
    assert serverops.apply_pending_restore(dd)
    assert (dd / "config.json").read_text() == '{"new": 1}'
    assert any((x / "config.json").read_text() == '{"old": 1}' for x in dd.glob("restore-previous-*"))
    assert not (dd / serverops.PENDING).exists()
    st = client.post(f"/api/server/backups/{b['name']}/restore", headers=admin, json={"items": ["database"]})
    assert st.status_code == 200 and st.json()["items"] == ["database"]
    assert client.get("/api/server/backups", headers=admin).json()["pending"]
    assert client.delete("/api/server/backups/restore", headers=admin).status_code == 200
    assert not client.get("/api/server/backups", headers=admin).json()["pending"]


def test_discovery_identifies_quiet_hosts(monkeypatch):
    import socket as _s, threading as _th
    from app import network
    assert network.guess_os([], ttl=128) == "Windows" and network.guess_os([], ttl=64) == "Linux/Unix"
    assert network.guess_os([], vendor="Apple") == "Apple device" and network.guess_os([], netbios=True) == "Windows"
    assert network.guess_os([135]) == "Windows" and network.guess_os([22, 80]) == "Linux/Unix" and network.guess_os([], 0) == "Unknown"
    assert network.vendor_of("2C:EA:7F:28:34:D6") == "Dell"
    # a fake NetBIOS node-status responder: the name and MAC are read from the reply
    srv = _s.socket(_s.AF_INET, _s.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    name = b"STUDENT1".ljust(15) + b"\x00" + b"\x04\x00"
    reply = b"\x13\x37\x84\x00" + b"\x00" * 8 + b"\x20" + b"CKAAAA" + b"A" * 26 + b"\x00\x00\x21\x00\x01" + b"\x00" * 6 + b"\x01" + name + bytes.fromhex("2cea7f2834d6")
    def serve():
        srv.settimeout(3)
        _, addr = srv.recvfrom(512)
        srv.sendto(reply, addr)
    t = _th.Thread(target=serve, daemon=True); t.start()
    real = _s.socket.sendto
    monkeypatch.setattr(_s.socket, "sendto", lambda self, d, a: real(self, d, ("127.0.0.1", port) if a[1] == 137 else a))
    assert network.netbios("127.0.0.1", 2) == ("STUDENT1", "2c:ea:7f:28:34:d6")
    srv.close()


def test_store_assets_keeps_earlier_ports_and_names_managed(client, admin):
    from app import db, ops
    db.insert("devices", name="STUDENT9", address="10.200.0.109", os_family="windows", protocol="winrm", status="online")
    ops.store_assets([{"address": "10.200.0.109", "ports": [5985, 5986], "os_guess": "Windows", "hostname": ""}])
    ops.store_assets([{"address": "10.200.0.109", "ports": [], "os_guess": "Unknown", "hostname": ""}])
    row = db.one("SELECT * FROM net_assets WHERE address='10.200.0.109'")
    assert row["ports"] == "[5985, 5986]" and row["os_guess"] == "Windows" and row["hostname"] == "STUDENT9"


def test_osbackup_commands_and_destinations(client, admin, tmp_path, monkeypatch):
    from app import osbackup, serverops
    cmd = osbackup.wbadmin_command("E:", ["C:", "D:"])
    assert cmd[:3] == ["wbadmin", "start", "backup"] and "-backupTarget:E:" in cmd and "-allCritical" in cmd and "-systemState" in cmd and "-include:C:,D:" in cmd
    assert "-backupTarget:\\\\nas\\bk" in osbackup.wbadmin_command("\\\\nas\\bk\\", ["C:"])
    assert osbackup.valid_win_target("E:") and osbackup.valid_win_target("\\\\nas\\bk") and not osbackup.valid_win_target("C:\\x;calc")
    t = osbackup.tar_command(["/proc", "/tmp"], ["/", "/boot"], ["--xattrs"])
    assert t[:2] == ["tar", "-C"] and "--one-file-system" in t and "--exclude=proc" in t and t[-2:] == [".", "boot"] and "--xattrs" in t
    # at least one destination is required, each is optional
    pol = {"enabled": True, "local_dir": str(tmp_path / "x"), "keep_last": 3, "scope": "custom", "items": ["database"], "passphrase": ""}
    r = client.put("/api/server/backups/policy", headers=admin, json={**pol, "local_enabled": False})
    assert r.status_code == 400 and "where backups go" in r.text
    # remote only: nothing stays on this server
    monkeypatch.setattr(serverops, "_open_sftp", lambda rem: (_ for _ in ()).throw(serverops.UserError("no sftp in tests")))
    cid = client.post("/api/credentials", headers=admin, json={"name": "sftp", "kind": "ssh_password", "username": "u", "password": "pw"})
    assert cid.status_code in (200, 201), cid.text
    rem = {"enabled": True, "host": "10.0.0.5", "port": 22, "path": "/bk", "credential_id": cid.json()["id"]}
    assert client.put("/api/server/backups/policy", headers=admin, json={**pol, "local_enabled": False, "remote": rem}).status_code == 200
    r = client.post("/api/server/backups/run", headers=admin)
    assert r.status_code == 400 and "nothing is kept on this server" in r.text
    assert not list((tmp_path / "x").glob("itcenteral-backup-*"))
    # Windows needs an image target when the operating system is part of the backup
    monkeypatch.setattr(osbackup, "SYSTEM", "Windows")
    bad = client.put("/api/server/backups/policy", headers=admin, json={**pol, "scope": "full", "passphrase": "long enough pass"})
    assert bad.status_code == 400 and "image target" in bad.text


def test_linux_system_archive_roundtrip(tmp_path, monkeypatch):
    import platform, tarfile
    import pytest as _p
    if platform.system() != "Linux":
        _p.skip("Linux only")
    from app import osbackup, serverops
    import shutil, tempfile
    from pathlib import Path as _P
    src = _P(tempfile.mkdtemp(dir=str(_P(__file__).resolve().parent)))  # not under /tmp, which a system archive skips
    _p.importorskip("tarfile")
    (src / "etc").mkdir(parents=True)
    (src / "etc" / "hostname").write_text("box\n")
    (src / "tmp").mkdir()
    (src / "tmp" / "skipme").write_text("x")
    monkeypatch.setattr(osbackup, "SYSTEM", "Linux")
    monkeypatch.setattr(osbackup, "_mounts", lambda: [str(src)])
    monkeypatch.setattr(osbackup, "is_elevated", lambda: True)
    out = osbackup.capture_image(tmp_path / "out", "itcenteral-backup-20261209-010101", "", 3, [str(src / "tmp")], lambda m: None)
    assert out.name == "itcenteral-backup-20261209-010101-os.tar.gz"
    with tarfile.open(out) as tf:
        names = tf.getnames()
    shutil.rmtree(src, ignore_errors=True)
    assert any(n.endswith("etc/hostname") for n in names) and not any("skipme" in n for n in names)
    # retention removes a data archive and its operating-system file together
    files = [("itcenteral-backup-20261201-000000.zip", 1.0), ("itcenteral-backup-20261201-000000-os.tar.gz", 1.0),
             ("itcenteral-backup-20261208-000000.zip", 9.0), ("itcenteral-backup-20261208-000000-os.tar.gz", 9.0)]
    assert sorted(serverops._expire_sets(files, {"keep_last": 1, "keep_days": 0})) == ["itcenteral-backup-20261201-000000-os.tar.gz", "itcenteral-backup-20261201-000000.zip"]


def test_standalone_decrypt_script(tmp_path, monkeypatch):
    import importlib.util, getpass, sys as _sys
    from pathlib import Path as _P
    from app import serverops
    spec = importlib.util.spec_from_file_location("itcbak", _P(__file__).resolve().parents[1] / "scripts" / "itcbak.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    plain = tmp_path / "a.tar.gz"
    plain.write_bytes(b"hello world" * 1000)
    sealed = tmp_path / "a.tar.gz.itcbak"
    serverops._seal_file(plain, sealed, "pass phrase 2")
    monkeypatch.setattr(getpass, "getpass", lambda *_: "pass phrase 2")
    monkeypatch.setattr(_sys, "argv", ["itcbak.py", str(sealed), str(tmp_path / "out.tar.gz")])
    mod.main()
    assert (tmp_path / "out.tar.gz").read_bytes() == plain.read_bytes()
