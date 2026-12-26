from datetime import datetime, timedelta, timezone
import ipaddress
from pathlib import Path
import socket
import ssl
import threading

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import pytest

from backend.app.config import settings
from backend.app.services.email_service import EmailService


def _generate_ca(tmp_path: Path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "AegisOps Test CA")])
    now = datetime.now(timezone.utc)
    ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(ski, critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=True,
                crl_sign=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    ca_path = tmp_path / "test_ca.pem"
    ca_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return key, cert, ca_path


def _generate_leaf(
    tmp_path: Path,
    name: str,
    *,
    ca_key,
    ca_cert,
    common_name: str,
    san_entries: list[x509.GeneralName],
    self_signed: bool = False,
):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    issuer = subject if self_signed else ca_cert.subject
    signer_key = key if self_signed else ca_key
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .add_extension(
            x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
    )
    if not self_signed:
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
    cert = builder.sign(signer_key, hashes.SHA256())
    cert_path = tmp_path / f"{name}.crt.pem"
    key_path = tmp_path / f"{name}.key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


class _LocalStartTlsSmtpServer:
    """Minimal single-connection local SMTP server supporting STARTTLS, AUTH PLAIN, and DATA."""

    def __init__(self, cert_path: Path, key_path: Path) -> None:
        self.server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.server_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(1)
        self.sock.settimeout(5.0)
        self.commands_after_tls: list[str] = []
        self.tls_error: Exception | None = None
        self.received_message = ""
        self._thread = threading.Thread(target=self._serve_once, daemon=True)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *_exc):
        self._thread.join(timeout=5.0)
        self.sock.close()

    def _serve_once(self) -> None:
        try:
            raw_conn, _addr = self.sock.accept()
        except OSError:
            return
        try:
            raw_conn.settimeout(5.0)
            raw_conn.sendall(b"220 localhost ESMTP test\r\n")
            conn = raw_conn
            in_tls = False
            while True:
                data = self._readline(conn)
                if not data:
                    break
                upper = data.upper()
                if in_tls:
                    self.commands_after_tls.append(upper.split()[0])
                if upper.startswith("EHLO") or upper.startswith("HELO"):
                    caps = b"250-localhost\r\n250-STARTTLS\r\n250 AUTH PLAIN\r\n"
                    if in_tls:
                        caps = b"250-localhost\r\n250 AUTH PLAIN\r\n"
                    conn.sendall(caps)
                elif upper.startswith("STARTTLS"):
                    conn.sendall(b"220 Ready to start TLS\r\n")
                    try:
                        conn = self.server_ctx.wrap_socket(raw_conn, server_side=True)
                        conn.settimeout(5.0)
                        in_tls = True
                    except Exception as exc:
                        self.tls_error = exc
                        return
                elif upper.startswith("AUTH PLAIN"):
                    conn.sendall(b"235 2.7.0 Authentication successful\r\n")
                elif upper.startswith("MAIL FROM"):
                    conn.sendall(b"250 OK\r\n")
                elif upper.startswith("RCPT TO"):
                    conn.sendall(b"250 OK\r\n")
                elif upper == "DATA":
                    conn.sendall(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                    lines = []
                    while True:
                        raw_ln = self._readline(conn, strip_empty=False)
                        if not raw_ln:
                            break
                        ln = raw_ln.strip()
                        if ln == ".":
                            break
                        lines.append(ln)
                    self.received_message = "\n".join(lines)
                    conn.sendall(b"250 OK queued\r\n")
                elif upper.startswith("QUIT"):
                    conn.sendall(b"221 Bye\r\n")
                    break
                else:
                    conn.sendall(b"250 OK\r\n")
            try:
                conn.close()
            except OSError:
                pass
        finally:
            try:
                raw_conn.close()
            except OSError:
                pass

    @staticmethod
    def _readline(conn: socket.socket, strip_empty: bool = True) -> str:
        buf = bytearray()
        while True:
            ch = conn.recv(1)
            if not ch:
                break
            buf.extend(ch)
            if ch == b"\n":
                break
        decoded = buf.decode("utf-8", errors="replace")
        return decoded.strip() if strip_empty else decoded


def _configure_smtp(monkeypatch, port: int, ca_path: Path) -> None:
    monkeypatch.setenv("SSL_CERT_FILE", str(ca_path))
    monkeypatch.setattr(settings, "smtp_host", "127.0.0.1")
    monkeypatch.setattr(settings, "smtp_port", port)
    monkeypatch.setattr(settings, "smtp_from_email", "noreply@aegisops.test")
    monkeypatch.setattr(settings, "smtp_username", "smtp-secret-user")
    monkeypatch.setattr(settings, "smtp_password", "smtp-super-secret-password")
    monkeypatch.setattr(settings, "smtp_use_tls", True)


def test_starttls_accepts_valid_trusted_certificate(tmp_path: Path, monkeypatch):
    ca_key, ca_cert, ca_path = _generate_ca(tmp_path)
    cert_path, key_path = _generate_leaf(
        tmp_path,
        "valid_loopback",
        ca_key=ca_key,
        ca_cert=ca_cert,
        common_name="127.0.0.1",
        san_entries=[x509.IPAddress(ipaddress.ip_address("127.0.0.1"))],
    )
    svc = EmailService()
    with _LocalStartTlsSmtpServer(cert_path, key_path) as server:
        _configure_smtp(monkeypatch, server.port, ca_path)
        assert svc.send_email(to_email="ops@aegisops.test", subject="TLS OK", text_body="Hello TLS") is True

    assert server.tls_error is None
    assert "AUTH" in server.commands_after_tls
    assert "DATA" in server.commands_after_tls
    assert "Hello TLS" in server.received_message


def test_starttls_rejects_untrusted_certificate_without_sending_credentials(tmp_path: Path, monkeypatch):
    ca_key, ca_cert, ca_path = _generate_ca(tmp_path)
    untrusted_cert, untrusted_key = _generate_leaf(
        tmp_path,
        "untrusted_self_signed",
        ca_key=ca_key,
        ca_cert=ca_cert,
        common_name="127.0.0.1",
        san_entries=[x509.IPAddress(ipaddress.ip_address("127.0.0.1"))],
        self_signed=True,
    )
    svc = EmailService()
    with _LocalStartTlsSmtpServer(untrusted_cert, untrusted_key) as server:
        _configure_smtp(monkeypatch, server.port, ca_path)
        with pytest.raises(ssl.SSLCertVerificationError):
            svc.send_email(to_email="ops@aegisops.test", subject="Should Fail", text_body="Secret")

    assert "AUTH" not in server.commands_after_tls
    assert "MAIL" not in server.commands_after_tls
    assert "DATA" not in server.commands_after_tls
    assert server.received_message == ""


def test_starttls_rejects_hostname_mismatch_without_sending_credentials(tmp_path: Path, monkeypatch):
    ca_key, ca_cert, ca_path = _generate_ca(tmp_path)
    mismatch_cert, mismatch_key = _generate_leaf(
        tmp_path,
        "wrong_hostname",
        ca_key=ca_key,
        ca_cert=ca_cert,
        common_name="wrong-host.example",
        san_entries=[x509.DNSName("wrong-host.example")],
    )
    svc = EmailService()
    with _LocalStartTlsSmtpServer(mismatch_cert, mismatch_key) as server:
        _configure_smtp(monkeypatch, server.port, ca_path)
        with pytest.raises(ssl.SSLCertVerificationError):
            svc.send_email(to_email="ops@aegisops.test", subject="Should Fail", text_body="Secret")

    assert "AUTH" not in server.commands_after_tls
    assert "MAIL" not in server.commands_after_tls
    assert "DATA" not in server.commands_after_tls
    assert server.received_message == ""


def test_password_changed_notification_fails_closed_on_invalid_tls(tmp_path: Path, monkeypatch):
    ca_key, ca_cert, ca_path = _generate_ca(tmp_path)
    untrusted_cert, untrusted_key = _generate_leaf(
        tmp_path,
        "untrusted_notify",
        ca_key=ca_key,
        ca_cert=ca_cert,
        common_name="127.0.0.1",
        san_entries=[x509.IPAddress(ipaddress.ip_address("127.0.0.1"))],
        self_signed=True,
    )
    svc = EmailService()
    with _LocalStartTlsSmtpServer(untrusted_cert, untrusted_key) as server:
        _configure_smtp(monkeypatch, server.port, ca_path)
        assert svc.send_password_changed_notification(to_email="ops@aegisops.test", full_name="Ops") is False

    assert "AUTH" not in server.commands_after_tls
    assert "DATA" not in server.commands_after_tls
    assert server.received_message == ""
