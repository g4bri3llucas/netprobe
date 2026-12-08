"""Service identification from banners and well-known ports."""

from __future__ import annotations

import re
from dataclasses import dataclass

# fmt: off
WELL_KNOWN_PORTS: dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap",
    389: "ldap", 443: "https", 445: "microsoft-ds", 465: "smtps", 587: "submission",
    636: "ldaps", 993: "imaps", 995: "pop3s", 1433: "mssql", 1723: "pptp",
    2049: "nfs", 3000: "http-alt", 3306: "mysql", 3389: "rdp", 5000: "http-alt",
    5432: "postgresql", 5900: "vnc", 6379: "redis", 8000: "http-alt", 8080: "http-proxy",
    8443: "https-alt", 8888: "http-alt", 9200: "elasticsearch", 27017: "mongodb",
}
# fmt: on

# (service, regex, default product). The first match wins, so specific patterns
# come before generic ones. Named groups "product" and "version" are optional.
_SIGNATURES: list[tuple[str, re.Pattern[bytes], str | None]] = [
    ("ssh", re.compile(rb"^SSH-[\d.]+-(?P<product>[A-Za-z]+)[_-]?(?P<version>[\w.]+)?"), None),
    (
        "http",
        re.compile(
            rb"^HTTP/\d.*?^server:[ \t]*(?P<product>[^/\s]+)(?:/(?P<version>\S+))?",
            re.S | re.M | re.I,
        ),
        None,
    ),
    ("http", re.compile(rb"^HTTP/\d"), None),
    (
        "ftp",
        re.compile(
            rb"^220[ -].*?(?P<product>vsFTPd|ProFTPD|Pure-FTPd|FileZilla Server)"
            rb"[ /]?(?P<version>\d[\w.]*)?",
            re.I,
        ),
        None,
    ),
    ("ftp", re.compile(rb"^220[ -].*ftp", re.I), None),
    (
        "smtp",
        re.compile(
            rb"^220[ -].*?(?P<product>Postfix|Exim|Sendmail|Microsoft ESMTP)"
            rb"(?:[ /](?P<version>\d[\d.]*))?",
            re.I,
        ),
        None,
    ),
    ("smtp", re.compile(rb"^220[ -].*SMTP", re.I), None),
    ("pop3", re.compile(rb"^\+OK"), None),
    ("imap", re.compile(rb"^\* OK"), None),
    # MySQL/MariaDB handshake: 4-byte header, protocol 10, null-terminated version.
    ("mysql", re.compile(rb"^.{4}\x0a(?P<version>\d[\w.-]*)\x00", re.S), "MySQL"),
    ("vnc", re.compile(rb"^RFB (?P<version>\d{3}\.\d{3})"), "VNC"),
    ("redis", re.compile(rb"^-(?:ERR unknown command|NOAUTH|DENIED)"), "Redis"),
    ("telnet", re.compile(rb"^\xff[\xfb-\xfe]"), None),  # IAC option negotiation
]


@dataclass(slots=True, frozen=True)
class ServiceInfo:
    name: str | None
    product: str | None = None
    version: str | None = None
    method: str = "unknown"


def _escape(ch: str) -> str:
    if ch.isprintable():
        return ch
    return f"\\x{ord(ch):02x}" if ord(ch) < 256 else f"\\u{ord(ch):04x}"


def safe_text(data: bytes, max_len: int = 200) -> str:
    """Make untrusted bytes safe to print: one line, no control characters.

    Banners come from the scanned machine, so they could hold ANSI escape codes
    meant to mess with the terminal of whoever runs the scan.
    """
    text = data.decode("utf-8", errors="replace")
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    text = " | ".join(lines)
    text = "".join(_escape(ch) for ch in text)
    if len(text) > max_len:
        text = text[: max_len - 3] + "..."
    return text


def _group(match: re.Match[bytes], name: str) -> str | None:
    value = match.groupdict().get(name)
    if not value:
        return None
    return safe_text(value, max_len=60) or None


def identify(port: int, banner: bytes | None) -> ServiceInfo:
    """Guess the service from its banner, falling back to the port number."""
    if banner:
        for service, pattern, default_product in _SIGNATURES:
            match = pattern.search(banner)
            if match:
                product = _group(match, "product") or default_product
                return ServiceInfo(service, product, _group(match, "version"), "banner")

    name = WELL_KNOWN_PORTS.get(port)
    return ServiceInfo(name, method="port" if name else "unknown")
