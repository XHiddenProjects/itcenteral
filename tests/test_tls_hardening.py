"""Regression tests for the CodeQL findings: TLS >= 1.2 only, and no internal error text in API responses."""
import datetime as dt
import socket
import ssl
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from app import network


def _self_signed(tmp_path, days=90):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
            .sign(key, hashes.SHA256()))
    cf, kf = tmp_path / "c.pem", tmp_path / "k.pem"
    cf.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    kf.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
    return cf, kf


def _tls_server(cf, kf, max_version=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if max_version:
        ctx.maximum_version = max_version
    ctx.load_cert_chain(cf, kf)
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(5)
    stop = threading.Event()

    def loop():
        sock.settimeout(0.3)
        while not stop.is_set():
            try:
                c, _ = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                with ctx.wrap_socket(c, server_side=True):
                    pass
            except (ssl.SSLError, OSError):
                pass
    threading.Thread(target=loop, daemon=True).start()
    return sock, stop


def test_self_signed_cert_is_read_and_flagged_untrusted(tmp_path):
    cf, kf = _self_signed(tmp_path)
    sock, stop = _tls_server(cf, kf)
    try:
        r = network.tls_check("127.0.0.1", sock.getsockname()[1])
    finally:
        stop.set(); sock.close()
    assert r["protocol"] in ("TLSv1.2", "TLSv1.3")
    assert r["trusted"] is False and any("Not trusted" in w for w in r["warnings"])
    assert any("self-signed certificate" in w for w in r["warnings"])          # fixed text, not the raw SSL error
    assert not any("[SSL" in w or "_ssl.c" in w or "CERTIFICATE_VERIFY_FAILED" in w for w in r["warnings"])
    assert "localhost" in r["san"] and 85 <= r["days_left"] <= 90


def test_expired_style_warning_when_expiring_soon(tmp_path):
    cf, kf = _self_signed(tmp_path, days=10)
    sock, stop = _tls_server(cf, kf)
    try:
        r = network.tls_check("127.0.0.1", sock.getsockname()[1])
    finally:
        stop.set(); sock.close()
    assert any("Expires in" in w for w in r["warnings"])


def test_handshake_never_negotiates_below_tls12(tmp_path, monkeypatch):
    """The client contexts must carry minimum_version >= TLS 1.2."""
    seen = []
    real = ssl.SSLContext.wrap_socket

    def spy(self, *a, **k):
        seen.append(self.minimum_version)
        return real(self, *a, **k)
    monkeypatch.setattr(ssl.SSLContext, "wrap_socket", spy)
    cf, kf = _self_signed(tmp_path)
    sock, stop = _tls_server(cf, kf)
    try:
        network.tls_check("127.0.0.1", sock.getsockname()[1])
    finally:
        stop.set(); sock.close()
    assert len(seen) >= 2 and all(v >= ssl.TLSVersion.TLSv1_2 for v in seen)


def test_safe_error_hides_internals():
    assert network.safe_error(ConnectionRefusedError(111, "Connection refused /secret/path")) == "Connection refused"
    assert network.safe_error(socket.gaierror(-2, "Name or service not known")) == "Host name could not be resolved"
    assert "secret" not in network.safe_error(OSError("secret detail /etc/shadow"))
    assert "secret" not in network.safe_error(RuntimeError("secret"))


def test_api_tls_error_has_no_internal_details(client, tech):
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()   # closed port
    r = client.post("/api/network/tls", headers=tech, json={"host": "127.0.0.1", "port": port})
    assert r.status_code == 502
    d = r.json()["detail"]
    assert d == "TLS check failed: Connection refused"
    assert "Errno" not in d and "127.0.0.1" not in d and "Traceback" not in d


def test_api_snmp_error_has_no_internal_details(client, tech, monkeypatch):
    from app import db
    aid = db.insert("net_assets", address="127.0.0.9", ports="[]", snmp="{}", first_seen=1.0, last_seen=1.0)

    def boom(*a, **k):
        raise RuntimeError("internal path /opt/x and secret")
    monkeypatch.setattr(network, "snmp_get", boom)
    r = client.post(f"/api/network/assets/{aid}/snmp", headers=tech, json={"community": "public"})
    assert r.status_code == 502 and r.json()["detail"] == "SNMP query failed"
    monkeypatch.setattr(network, "snmp_get", lambda *a, **k: (_ for _ in ()).throw(socket.timeout()))
    r = client.post(f"/api/network/assets/{aid}/snmp", headers=tech, json={"community": "public"})
    assert r.status_code == 502 and "No SNMP response" in r.json()["detail"]


# ---- error text from libraries must never reach API responses -------------------------------------------------
def test_library_valueerror_is_not_echoed(client, tech, monkeypatch):
    from app import network as net

    def boom(*a, **k):
        raise ValueError("invalid literal for int() with base 10: '/opt/secret/path'")
    monkeypatch.setattr(net, "parse_scope", boom)
    r = client.post("/api/network/discover", headers=tech, json={"cidr": "10.0.0.0/24"})
    assert r.status_code == 400 and r.json()["detail"] == "Invalid request"


def test_own_validation_messages_still_shown(client, tech):
    r = client.post("/api/network/discover", headers=tech, json={"cidr": "8.8.8.0/24"})
    assert r.status_code == 400 and "Public ranges are blocked" in r.json()["detail"]


def test_connector_errors_are_sanitized(monkeypatch):
    import paramiko
    from app import connectors

    class FakeClient:
        def set_missing_host_key_policy(self, p): pass
        def connect(self, **k): raise paramiko.SSHException("internal banner /etc/ssh/secret_key failure")
    monkeypatch.setattr(connectors.paramiko, "SSHClient", lambda: FakeClient())
    dev = {"id": 1, "address": "10.0.0.1", "port": 22, "os_family": "linux", "protocol": "ssh"}
    with pytest.raises(connectors.ConnectError) as ei:
        connectors.SSHConnector(dev, {"kind": "ssh_password", "username": "u", "password": "p"})
    assert "secret_key" not in str(ei.value) and "SSH connection failed" in str(ei.value)


def test_ad_and_update_errors_are_sanitized(monkeypatch):
    import ldap3
    from app import ad, updater
    monkeypatch.setattr(ad, "get_config", lambda: {"server": "dc", "port": 636, "use_ssl": True, "verify_tls": True,
                                                   "base_dn": "DC=x", "bind_user": "u", "bind_password": "x"})
    monkeypatch.setattr(ad.security, "unseal", lambda b: {"p": "pw"})

    def boom(*a, **k):
        raise ldap3.core.exceptions.LDAPSocketOpenError("socket ssl wrapping error: /usr/lib/secret")
    monkeypatch.setattr(ad.ldap3, "Connection", boom)
    with pytest.raises(ad.ADError) as ei:
        ad.connect()
    assert "secret" not in str(ei.value)

    import requests
    from app import db
    db.set_setting("update_repo", "acme/itcenteral")
    monkeypatch.setattr(updater.requests, "get", lambda *a, **k: (_ for _ in ()).throw(requests.ConnectionError("proxy 10.9.8.7 secret")))
    with pytest.raises(updater.UpdateError) as ei:
        updater.check()
    assert "10.9.8.7" not in str(ei.value) and "Could not reach the update server" in str(ei.value)


# ---- PublicError / public_message ------------------------------------------------------------------------------
def test_public_message_only_shows_own_error_types():
    from app.errors import PublicError, UserError, public_message
    from app import ad, connectors, updater
    assert public_message(UserError("Invalid host")) == "Invalid host"
    assert public_message(connectors.ConnectError("SSH authentication failed")) == "SSH authentication failed"
    assert public_message(ad.ADError("User x not found")) == "User x not found"
    assert public_message(updater.UpdateError("Already up to date")) == "Already up to date"
    assert issubclass(UserError, ValueError) and issubclass(UserError, PublicError)
    for e in (RuntimeError("secret /opt/x"), KeyError("password"), OSError("Errno 13 /etc/shadow")):
        assert "secret" not in public_message(e) and "shadow" not in public_message(e) and "password" not in public_message(e)


def test_task_log_hides_unexpected_errors():
    import time
    from app import db, ops

    def bad(log):
        raise RuntimeError("db password is hunter2 in /opt/secret.cfg")
    tid = ops.submit("test", "x", bad)
    for _ in range(50):
        t = db.one("SELECT * FROM tasks WHERE id=?", (tid,))
        if t["status"] in ("done", "failed"):
            break
        time.sleep(0.1)
    assert t["status"] == "failed" and "hunter2" not in t["log"] and "secret.cfg" not in t["log"]
    assert "E-INTERNAL" in t["log"] and "ref " in t["log"]


def test_monitor_detail_hides_internal_errors(monkeypatch):
    from app import network
    monkeypatch.setattr(network.requests, "get", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("proxy at 10.1.2.3 secret")))
    status, _, detail = network.check_monitor("http", "https://example.invalid")
    assert status == "down" and "10.1.2.3" not in detail and "secret" not in detail
