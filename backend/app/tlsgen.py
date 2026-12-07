"""Self-signed HTTPS certificate generation for the Server settings page."""
import datetime
import ipaddress
import os
import re
import socket

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .config import DATA_DIR
from .errors import UserError

TLS_DIR = DATA_DIR / "tls"
_DNS = re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")


def default_names(extra_ips: list[str]) -> list[str]:
    """What the certificate should cover by default: this computer's names and the addresses other machines use."""
    names = []
    host = socket.gethostname()
    for n in (host, host.split(".")[0], "localhost", *extra_ips, "127.0.0.1"):
        if n and n not in names:
            names.append(n)
    return names


def _san(name: str):
    try:
        return x509.IPAddress(ipaddress.ip_address(name))
    except ValueError:
        if not _DNS.match(name) or name.startswith("-"):
            raise UserError(f"“{name}” is not a valid host name or IP address")
        return x509.DNSName(name)


def _write_atomic(path, data: bytes, mode: int) -> None:
    tmp = path.with_name(path.name + f".{os.getpid()}.tmp")
    try:
        tmp.unlink()
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    os.replace(tmp, path)  # atomic, overwrites an existing file (also on Windows)


def generate(names: list[str], days: int = 825) -> dict:
    names = [n.strip() for n in names if n and n.strip()]
    if not names:
        raise UserError("Enter at least one host name or IP address for the certificate")
    if len(names) > 25:
        raise UserError("Too many names for one certificate (maximum 25)")
    if not 1 <= days <= 825:
        raise UserError("Validity must be between 1 and 825 days")
    sans = [_san(n) for n in dict.fromkeys(names)]
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0][:64]), x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ITCenteral (self-signed)")])
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName(sans), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=False, content_commitment=False, data_encipherment=False, key_agreement=True,
                                         key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(key, hashes.SHA256()))
    TLS_DIR.mkdir(parents=True, exist_ok=True)
    crt_path, key_path = TLS_DIR / "itcenteral.crt", TLS_DIR / "itcenteral.key"
    pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    # Replace any earlier certificate: write new files beside the old ones and swap them in (works whether or not the old files exist,
    # and a half-written file is never left behind). Older timestamped copies from previous versions are removed.
    _write_atomic(key_path, key_pem, 0o600)  # private key is never readable by other users
    _write_atomic(crt_path, pem, 0o644)
    for old in list(TLS_DIR.glob("itcenteral-*.crt")) + list(TLS_DIR.glob("itcenteral-*.key")):
        try:
            old.unlink()
        except OSError:
            pass
    fp = cert.fingerprint(hashes.SHA256()).hex().upper()
    return {"tls_cert": str(crt_path), "tls_key": str(key_path), "names": list(dict.fromkeys(names)), "not_after": cert.not_valid_after_utc.isoformat(),
            "sha256": ":".join(fp[i:i + 2] for i in range(0, len(fp), 2)), "cert_pem": pem.decode()}
