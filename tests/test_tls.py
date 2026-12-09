import asyncio
import contextlib
import datetime as dt
import ipaddress
import socket
import ssl
import threading
import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from netprobe.scanner import ScanConfig, scan
from netprobe.tls import analyze, inspect_tls

# ---------------------------------------------------------------- helpers


def make_cert(tmp_path, name: str, valid_from: dt.datetime, valid_until: dt.datetime):
    """Write a self-signed cert for "localhost"/127.0.0.1 and its key; return their paths."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)  # issuer == subject: self-signed
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(valid_from)
        .not_valid_after(valid_until)
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp_path / f"{name}.pem", tmp_path / f"{name}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return str(cert_path), str(key_path)


def days_from_now(days: int) -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=days)


@pytest.fixture
def valid_cert(tmp_path):
    return make_cert(tmp_path, "valid", days_from_now(-1), days_from_now(365))


@pytest.fixture
def expired_cert(tmp_path):
    return make_cert(tmp_path, "expired", days_from_now(-30), days_from_now(-1))


async def tls_server(cert_path: str, key_path: str) -> tuple[asyncio.Server, int]:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert_path, key_path)

    async def handle(reader, writer):
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=ctx)
    return server, server.sockets[0].getsockname()[1]


def run_inspect(cert, **kwargs):
    async def main():
        server, port = await tls_server(*cert)
        async with server:
            return await inspect_tls("127.0.0.1", port, timeout=3, **kwargs)

    return asyncio.run(main())


@pytest.fixture
def sni_only_port(valid_cert):
    """A TLS server that, like many CDNs, refuses clients that send no SNI hostname.

    It runs in a plain thread because asyncio's TLS server may reset the connection
    before the refusal alert reaches the client.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(*valid_cert)

    def check_sni(sock, server_name, context):
        return ssl.ALERT_DESCRIPTION_HANDSHAKE_FAILURE if server_name is None else None

    ctx.sni_callback = check_sni
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return  # listener closed: test finished
            with conn, contextlib.suppress(OSError):  # ssl.SSLError is an OSError
                ctx.wrap_socket(conn, server_side=True).close()

    threading.Thread(target=serve, daemon=True).start()
    yield listener.getsockname()[1]
    listener.close()


# ---------------------------------------------------------------- analyze() (no network)

CERT = {
    "subject": ((("commonName", "example.com"),),),
    "issuer": ((("countryName", "US"),), (("organizationName", "Let's Encrypt"),)),
    "subjectAltName": (("DNS", "example.com"), ("DNS", "www.example.com")),
    "notAfter": "Jan 31 00:00:00 2027 GMT",
}
JAN_1_2027 = ssl.cert_time_to_seconds("Jan  1 00:00:00 2027 GMT")


def test_analyze_reads_certificate_fields():
    info = analyze("TLSv1.3", "TLS_AES_256_GCM_SHA384", CERT, None, now=JAN_1_2027)
    assert info.trusted
    assert info.subject == "example.com"
    assert info.issuer == "Let's Encrypt"  # falls back to organizationName
    assert info.sans == ("example.com", "www.example.com")
    assert info.not_after == "2027-01-31T00:00:00+00:00"
    assert info.days_left == 30
    assert info.issues == ()


def test_analyze_warns_about_expiring_certificate():
    info = analyze("TLSv1.3", None, CERT, None, now=JAN_1_2027 + 20 * 86400)
    assert info.issues == ("certificate expires in 10 days",)


def test_analyze_flags_deprecated_protocol_and_untrusted_cert():
    info = analyze("TLSv1", None, None, "self-signed certificate", now=time.time())
    assert not info.trusted
    assert info.issues == (
        "deprecated protocol TLSv1",
        "untrusted certificate: self-signed certificate",
    )


# ---------------------------------------------------------------- inspect_tls() (local server)


def test_untrusted_self_signed_certificate(valid_cert):
    info = run_inspect(valid_cert)
    assert info is not None
    assert info.version in ("TLSv1.2", "TLSv1.3")
    assert not info.trusted
    assert any("self" in issue and "signed" in issue for issue in info.issues)


def test_trusted_certificate_with_matching_hostname(valid_cert):
    info = run_inspect(valid_cert, host="localhost", cafile=valid_cert[0])
    assert info.trusted
    assert info.subject == "localhost"
    assert "localhost" in info.sans
    assert 363 <= info.days_left <= 365
    assert info.issues == ()


def test_hostname_mismatch(valid_cert):
    info = run_inspect(valid_cert, host="wrong.example", cafile=valid_cert[0])
    assert not info.trusted
    assert any("mismatch" in issue.lower() for issue in info.issues)


def test_expired_certificate(expired_cert):
    info = run_inspect(expired_cert, cafile=expired_cert[0])
    assert not info.trusted
    assert any("expired" in issue for issue in info.issues)


def test_server_that_requires_sni(sni_only_port):
    refused = asyncio.run(inspect_tls("127.0.0.1", sni_only_port, timeout=3))
    assert refused is not None  # it speaks TLS, it just refused us
    assert refused.version is None
    assert "scan by hostname" in refused.issues[0]

    accepted = asyncio.run(inspect_tls("127.0.0.1", sni_only_port, "localhost", timeout=3))
    assert accepted.version in ("TLSv1.2", "TLSv1.3")


def test_plain_tcp_service_is_not_tls():
    async def main():
        async def handle(reader, writer):
            writer.write(b"SSH-2.0-OpenSSH_9.6\r\n")
            writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        async with server:
            return await inspect_tls("127.0.0.1", port, timeout=2)

    assert asyncio.run(main()) is None


def test_scan_attaches_tls_info(valid_cert):
    async def main():
        server, port = await tls_server(*valid_cert)
        config = ScanConfig(timeout=2, retries=0, tls_ports=frozenset({port}))
        async with server:
            return [r async for r in scan([("localhost", "127.0.0.1")], [port], config)]

    [result] = asyncio.run(main())
    assert result.tls is not None
    assert result.tls.subject is None  # untrusted, so no parsed details
    assert not result.tls.trusted
