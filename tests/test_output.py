import csv
import io
import json

from netprobe.output import (
    ScanReport,
    csv_safe,
    md_safe,
    render_table,
    sort_key,
    write_csv,
    write_json,
    write_markdown,
)
from netprobe.scanner import PortResult, PortState
from netprobe.tls import TlsInfo

TLS = TlsInfo(
    version="TLSv1.2",
    cipher="ECDHE-RSA-AES128-GCM-SHA256",
    trusted=False,
    issues=("untrusted certificate: self-signed certificate",),
)


def make_report(open_ports=None) -> ScanReport:
    if open_ports is None:
        https = PortResult("web", "10.0.0.5", 443, PortState.OPEN, 1.5, "https", "nginx", "1.25")
        https.tls = TLS
        ssh = PortResult("web", "10.0.0.5", 22, PortState.OPEN, 0.8, "ssh", "OpenSSH", "9.6p1")
        ssh.banner = "SSH-2.0-OpenSSH_9.6p1"
        open_ports = [https, ssh]
    return ScanReport(
        targets=["10.0.0.0/24"],
        hosts_scanned=254,
        port_spec="top100",
        started_at="2026-12-09T12:00:00+00:00",
        finished_at="2026-12-09T12:00:05+00:00",
        duration_s=5.0,
        counts={"open": len(open_ports), "closed": 10, "filtered": 3},
        open_ports=open_ports,
    )


def test_sort_key_orders_ips_numerically():
    ips = ["10.0.0.10", "10.0.0.9", "10.0.0.100"]
    results = [PortResult(ip, ip, 80, PortState.OPEN) for ip in ips]
    assert [r.ip for r in sorted(results, key=sort_key)] == ["10.0.0.9", "10.0.0.10", "10.0.0.100"]


def test_json_report():
    out = io.StringIO()
    write_json(make_report(), out)
    data = json.loads(out.getvalue())
    assert data["tool"].startswith("netprobe ")
    assert data["counts"] == {"open": 2, "closed": 10, "filtered": 3}
    first = data["open_ports"][0]
    assert first["state"] == "open"
    assert first["tls"]["version"] == "TLSv1.2"
    assert first["tls"]["issues"] == ["untrusted certificate: self-signed certificate"]


def test_csv_report():
    out = io.StringIO()
    write_csv(make_report(), out)
    rows = list(csv.DictReader(io.StringIO(out.getvalue())))
    assert len(rows) == 2
    assert rows[0]["port"] == "443"
    assert rows[0]["tls_trusted"] == "False"
    assert rows[1]["banner"] == "SSH-2.0-OpenSSH_9.6p1"


def test_csv_safe_blocks_formula_injection():
    assert csv_safe('=HYPERLINK("http://evil")') == '\'=HYPERLINK("http://evil")'
    assert csv_safe("+1") == "'+1"
    assert csv_safe("SSH-2.0") == "SSH-2.0"
    assert csv_safe(None) == ""


def test_markdown_report():
    out = io.StringIO()
    write_markdown(make_report(), out)
    text = out.getvalue()
    assert "| web | 443 | https | nginx 1.25 | TLSv1.2 UNTRUSTED |  |" in text
    assert "## Issues" in text
    assert "`web:443` untrusted certificate" in text


def test_md_safe_escapes_table_breakers():
    assert md_safe("a|b`c") == "a\\|b\\`c"


def test_markdown_without_open_ports():
    out = io.StringIO()
    write_markdown(make_report(open_ports=[]), out)
    assert "No open ports found." in out.getvalue()


def test_table_plain_text():
    table = render_table(make_report(), color=False)
    assert "\033[" not in table
    lines = table.splitlines()
    assert lines[0].split() == ["HOST", "PORT", "SERVICE", "VERSION", "TLS", "BANNER"]
    assert "OpenSSH 9.6p1" in table
    assert "untrusted certificate" in table
    assert "254 host(s), ports top100 in 5.0s: 2 open, 10 closed, 3 filtered" in table


def test_table_with_color():
    table = render_table(make_report(), color=True)
    assert "\033[32m" in table
    assert "\033[31m" in table


def test_table_truncates_long_banners():
    long_banner = PortResult("h", "10.0.0.1", 80, PortState.OPEN, banner="x" * 200)
    table = render_table(make_report([long_banner]), banner_width=20)
    assert "x" * 17 + "..." in table
    assert "x" * 18 not in table


def test_colored_table_has_no_trailing_spaces_or_empty_color_codes():
    bare = PortResult("h", "10.0.0.1", 22, PortState.OPEN)
    lines = render_table(make_report([bare]), color=True).splitlines()
    row = lines[1]
    assert row == row.rstrip()
    assert "\033[2m\033[0m" not in row and "\033[2m " not in row
    assert row.endswith("?")
