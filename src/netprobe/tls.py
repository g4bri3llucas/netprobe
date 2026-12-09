"""TLS inspection: protocol version, certificate details and common problems."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import ssl
import time
from dataclasses import dataclass
from datetime import datetime, timezone

TLS_PORTS = frozenset({443, 465, 636, 853, 993, 995, 5986, 8443, 9443})
DEPRECATED_PROTOCOLS = frozenset({"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"})
EXPIRY_WARNING_DAYS = 30


@dataclass(slots=True, frozen=True)
class TlsInfo:
    version: str | None
    cipher: str | None
    trusted: bool
    subject: str | None = None
    issuer: str | None = None
    sans: tuple[str, ...] = ()
    not_after: str | None = None
    days_left: int | None = None
    issues: tuple[str, ...] = ()


def _name(rdns: tuple) -> str | None:
    # A certificate name is a tuple of RDNs, each one a tuple of (key, value) pairs.
    attrs = dict(pair for rdn in rdns for pair in rdn)
    return attrs.get("commonName") or attrs.get("organizationName")


def analyze(
    version: str | None,
    cipher: str | None,
    cert: dict | None,
    verify_error: str | None,
    now: float | None = None,
) -> TlsInfo:
    """Turn raw handshake data into a TlsInfo with a list of security issues."""
    now = time.time() if now is None else now
    issues: list[str] = []
    if version in DEPRECATED_PROTOCOLS:
        issues.append(f"deprecated protocol {version}")
    if verify_error:
        issues.append(f"untrusted certificate: {verify_error}")

    subject = issuer = not_after = None
    days_left = None
    sans: tuple[str, ...] = ()
    if cert:
        subject = _name(cert.get("subject", ()))
        issuer = _name(cert.get("issuer", ()))
        sans = tuple(v for k, v in cert.get("subjectAltName", ()) if k in ("DNS", "IP Address"))
        if "notAfter" in cert:
            expires = ssl.cert_time_to_seconds(cert["notAfter"])
            not_after = datetime.fromtimestamp(expires, tz=timezone.utc).isoformat()
            days_left = int((expires - now) // 86400)
            if 0 <= days_left < EXPIRY_WARNING_DAYS:
                issues.append(f"certificate expires in {days_left} days")

    return TlsInfo(
        version=version,
        cipher=cipher,
        trusted=verify_error is None,
        subject=subject,
        issuer=issuer,
        sans=sans,
        not_after=not_after,
        days_left=days_left,
        issues=tuple(issues),
    )


def _sni(host: str | None) -> str | None:
    """Hostname to send in SNI and verify against (None for bare IPs)."""
    if not host:
        return None
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return host
    return None


def _probe_context() -> ssl.SSLContext:
    """Accept anything: we only want to see what the server offers."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED  # so old servers still answer
    with contextlib.suppress(ssl.SSLError):
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    return ctx


def _verify_context(sni: str | None, cafile: str | None) -> ssl.SSLContext:
    """A strict context, like a browser: trusted chain and matching hostname."""
    ctx = ssl.create_default_context(cafile=cafile)
    ctx.check_hostname = sni is not None
    return ctx


async def _handshake(
    ip: str, port: int, ctx: ssl.SSLContext, sni: str | None, timeout: float
) -> tuple[str | None, str | None, dict]:
    _reader, writer = await asyncio.wait_for(
        asyncio.open_connection(ip, port, ssl=ctx, server_hostname=sni or ip), timeout
    )
    try:
        ssl_object = writer.get_extra_info("ssl_object")
        cipher = ssl_object.cipher()
        return ssl_object.version(), cipher[0] if cipher else None, ssl_object.getpeercert()
    finally:
        writer.close()
        with contextlib.suppress(OSError):
            await writer.wait_closed()


async def inspect_tls(
    ip: str,
    port: int,
    host: str | None = None,
    timeout: float = 3.0,
    cafile: str | None = None,
) -> TlsInfo | None:
    """Inspect the TLS service on ip:port, or return None if it doesn't speak TLS.

    Two handshakes are made:
      1. permissive: learns the protocol version and cipher the server picks;
      2. strict: checks the certificate the way a browser would. If it fails,
         OpenSSL's reason (expired, self-signed, wrong host...) becomes an issue.
    """
    sni = _sni(host)
    try:
        version, cipher, _ = await _handshake(ip, port, _probe_context(), sni, timeout)
    except ssl.SSLError as exc:
        # A TLS *alert* means the server speaks TLS but refused us (often because
        # no SNI hostname was sent). Anything else means it isn't TLS at all.
        if (exc.reason or "").startswith(("TLSV1_ALERT", "SSLV3_ALERT")):
            hint = "" if sni else "; scan by hostname to send SNI"
            issue = f"TLS handshake refused ({exc.reason}){hint}"
            return TlsInfo(version=None, cipher=None, trusted=False, issues=(issue,))
        return None
    except (OSError, asyncio.TimeoutError):
        return None

    cert, verify_error = None, None
    try:
        _, _, cert = await _handshake(ip, port, _verify_context(sni, cafile), sni, timeout)
    except ssl.SSLCertVerificationError as exc:
        verify_error = exc.verify_message
    except (OSError, asyncio.TimeoutError) as exc:
        verify_error = f"strict handshake failed ({type(exc).__name__})"

    return analyze(version, cipher, cert, verify_error)
