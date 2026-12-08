import pytest

from netprobe.services import identify, safe_text


@pytest.mark.parametrize(
    ("banner", "service", "product", "version"),
    [
        (b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n", "ssh", "OpenSSH", "9.6p1"),
        (b"SSH-2.0-dropbear_2022.83\r\n", "ssh", "dropbear", "2022.83"),
        (
            b"HTTP/1.1 200 OK\r\nDate: Mon, 01 Dec 2026\r\nServer: nginx/1.25.3\r\n\r\n",
            "http",
            "nginx",
            "1.25.3",
        ),
        (b"HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n", "http", None, None),
        (b"220 (vsFTPd 3.0.5)\r\n", "ftp", "vsFTPd", "3.0.5"),
        (b"220 Welcome to the FTP server\r\n", "ftp", None, None),
        (b"220 mail.example.com ESMTP Exim 4.96 Mon\r\n", "smtp", "Exim", "4.96"),
        (b"220 mail.example.com ESMTP Postfix (Ubuntu)\r\n", "smtp", "Postfix", None),
        (b"+OK Dovecot ready.\r\n", "pop3", None, None),
        (b"* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n", "imap", None, None),
        (b"J\x00\x00\x00\x0a8.0.36\x00\x08\x00\x00\x00", "mysql", "MySQL", "8.0.36"),
        (b"RFB 003.008\n", "vnc", "VNC", "003.008"),
        (b"-ERR unknown command 'HEAD'\r\n", "redis", "Redis", None),
        (b"\xff\xfd\x18\xff\xfd\x20", "telnet", None, None),
    ],
)
def test_identify_from_banner(banner, service, product, version):
    info = identify(9999, banner)
    assert (info.name, info.product, info.version) == (service, product, version)
    assert info.method == "banner"


def test_identify_falls_back_to_port():
    info = identify(3389, None)
    assert info.name == "rdp"
    assert info.method == "port"


def test_identify_unknown_banner_uses_port():
    info = identify(22, b"some random bytes")
    assert (info.name, info.method) == ("ssh", "port")


def test_identify_nothing_known():
    info = identify(31337, None)
    assert (info.name, info.method) == (None, "unknown")


def test_safe_text_joins_lines():
    assert safe_text(b"HTTP/1.1 200 OK\r\nServer: x\r\n\r\n") == "HTTP/1.1 200 OK | Server: x"


def test_safe_text_escapes_terminal_control_codes():
    # \x1b[2J clears the screen; a malicious banner must not reach the terminal raw.
    text = safe_text(b"evil\x1b[2Jbanner\x07")
    assert "\x1b" not in text and "\x07" not in text
    assert text == "evil\\x1b[2Jbanner\\x07"


def test_safe_text_truncates():
    assert safe_text(b"A" * 500, max_len=10) == "AAAAAAA..."


def test_malicious_server_header_is_sanitized():
    info = identify(80, b"HTTP/1.1 200 OK\r\nServer: ng\x1b[31minx/1.0\r\n\r\n")
    assert info.product is not None
    assert "\x1b" not in info.product
