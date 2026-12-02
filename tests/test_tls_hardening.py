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
