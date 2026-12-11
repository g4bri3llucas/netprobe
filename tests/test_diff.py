import json

import pytest

from netprobe.cli import EXIT_CHANGES, EXIT_ERROR, EXIT_OK, main
from netprobe.diff import (
    DiffError,
    FieldChange,
    compare_ports,
    diff_reports,
    diff_to_dict,
    load_report,
    parse_report,
    render_diff,
)
from netprobe.output import ScanReport, report_to_dict
from netprobe.scanner import PortResult, PortState
from netprobe.tls import TlsInfo


def port(
    port_number, service=None, product=None, version=None, host="web", ip="10.0.0.5", tls=None
):
    result = PortResult(host, ip, port_number, PortState.OPEN, 1.0, service, product, version)
    result.tls = tls
    return result


def report(*ports, port_spec="top100", targets=("10.0.0.0/24",), started="2026-12-09T12:00:00"):
    scan = ScanReport(
        targets=list(targets),
        hosts_scanned=254,
        port_spec=port_spec,
        started_at=started,
        finished_at=started,
        duration_s=1.0,
        counts={"open": len(ports), "closed": 0, "filtered": 0},
        open_ports=list(ports),
    )
    # Round-trip through JSON, exactly like a report saved with `scan -o x.json`.
    return json.loads(json.dumps(report_to_dict(scan)))


SSH = port(22, "ssh", "OpenSSH", "9.6p1")
HTTP = port(80, "http", "nginx", "1.25")


# ---------------------------------------------------------------- diff_reports


def test_identical_reports_have_no_changes():
    diff = diff_reports(report(SSH, HTTP), report(SSH, HTTP))
    assert not diff.has_changes
    assert diff.unchanged == 2
    assert diff.warnings == []


def test_opened_and_closed_ports():
    diff = diff_reports(report(SSH, HTTP), report(SSH, port(3306, "mysql")))
    assert [c.port for c in diff.opened] == [3306]
    assert [c.port for c in diff.closed] == [80]
    assert diff.unchanged == 1
    assert diff.has_changes


def test_same_port_on_another_host_is_a_different_port():
    other = port(22, "ssh", "OpenSSH", "9.6p1", host="db", ip="10.0.0.6")
    diff = diff_reports(report(SSH), report(SSH, other))
    assert [(c.host, c.port) for c in diff.opened] == [("db", 22)]


def test_hostname_moving_to_another_ip_is_not_a_change():
    old = port(443, "https", host="example.com", ip="93.184.216.34")
    new = port(443, "https", host="example.com", ip="93.184.216.35")
    diff = diff_reports(report(old), report(new))
    assert not diff.has_changes


def test_version_upgrade_is_reported_as_changed():
    upgraded = port(22, "ssh", "OpenSSH", "9.7p1")
    diff = diff_reports(report(SSH), report(upgraded))
    assert len(diff.changed) == 1
    assert diff.changed[0].changes == [FieldChange("version", "9.6p1", "9.7p1")]


def test_tls_changes_and_issues():
    old_tls = TlsInfo("TLSv1.2", "x", True, subject="web", not_after="2027-01-01")
    new_tls = TlsInfo(
        "TLSv1.3",
        "y",
        False,
        subject="web",
        not_after="2027-01-01",
        issues=("untrusted certificate: self-signed certificate",),
    )
    old = port(443, "https", tls=old_tls)
    new = port(443, "https", tls=new_tls)
    changes = diff_reports(report(old), report(new)).changed[0].changes
    assert FieldChange("tls version", "TLSv1.2", "TLSv1.3") in changes
    assert FieldChange("tls trusted", True, False) in changes
    assert FieldChange("issue", None, "untrusted certificate: self-signed certificate") in changes
    # The cipher is not compared: servers rotate it and it is not a security change by itself.
    assert all(c.field != "cipher" for c in changes)


def test_issue_that_went_away():
    old = {"host": "a", "ip": "10.0.0.1", "port": 443, "tls": {"issues": ["expires in 3 days"]}}
    new = {"host": "a", "ip": "10.0.0.1", "port": 443, "tls": {"issues": []}}
    assert compare_ports(old, new) == [FieldChange("issue", "expires in 3 days", None)]


def test_port_outside_the_new_scan_is_not_called_closed():
    old = report(SSH, port(8080, "http-proxy"), port_spec="22,8080")
    new = report(SSH, port_spec="22")
    diff = diff_reports(old, new)
    assert diff.closed == []
    assert [c.port for c in diff.unscanned] == [8080]
    assert not diff.has_changes
    assert any("different ports" in w for w in diff.warnings)


def test_different_targets_give_a_warning():
    diff = diff_reports(report(SSH, targets=["10.0.0.0/24"]), report(SSH, targets=["10.0.0.5"]))
    assert diff.warnings == ["the two scans had different targets"]


def test_results_are_sorted_by_ip_then_port():
    new = report(
        port(80, ip="10.0.0.10", host="10.0.0.10"),
        port(443, ip="10.0.0.9", host="10.0.0.9"),
        port(22, ip="10.0.0.9", host="10.0.0.9"),
    )
    diff = diff_reports(report(), new)
    assert [(c.ip, c.port) for c in diff.opened] == [
        ("10.0.0.9", 22),
        ("10.0.0.9", 443),
        ("10.0.0.10", 80),
    ]


def test_diff_to_dict_is_json_serializable():
    data = diff_to_dict(diff_reports(report(SSH), report(HTTP)))
    assert json.loads(json.dumps(data))["has_changes"] is True


# ---------------------------------------------------------------- rendering


def test_render_shows_each_kind_of_change():
    old = report(SSH, HTTP)
    new = report(port(22, "ssh", "OpenSSH", "9.7p1"), port(3306, "mysql", "MySQL", "8.0"))
    text = render_diff(diff_reports(old, new))
    assert "+ web:3306  opened  mysql MySQL 8.0" in text
    assert "- web:80  closed  http nginx 1.25" in text
    assert "~ web:22  changed" in text
    assert "version: 9.6p1 -> 9.7p1" in text
    assert "1 opened, 1 closed, 1 changed, 0 unchanged" in text
    assert "\033[" not in text


def test_render_no_changes():
    assert "No changes." in render_diff(diff_reports(report(SSH), report(SSH)))


def test_render_neutralizes_escape_codes_from_a_tampered_report():
    evil = report(SSH)
    evil["open_ports"][0]["version"] = "\033[2J\033[31mpwned"
    text = render_diff(diff_reports(report(SSH), evil))
    assert "\033" not in text


def test_render_with_color():
    text = render_diff(diff_reports(report(), report(SSH)), color=True)
    assert "\033[32m+ web:22" in text


# ---------------------------------------------------------------- loading


@pytest.mark.parametrize(
    "data",
    [
        [],
        {"targets": []},
        {"open_ports": "nope"},
        {"open_ports": [{"host": "a", "ip": "10.0.0.1"}]},
        {"open_ports": [{"host": "a", "ip": "10.0.0.1", "port": 0}]},
        {"open_ports": [{"host": "a", "ip": "10.0.0.1", "port": True}]},
        {"open_ports": [{"host": "a", "ip": "not-an-ip", "port": 22}]},
        {"open_ports": [{"host": "a", "ip": "10.0.0.1", "port": 22, "tls": "x"}]},
    ],
)
def test_parse_report_rejects_bad_data(data):
    with pytest.raises(DiffError):
        parse_report(data)


def test_load_report_rejects_invalid_json(tmp_path):
    path = tmp_path / "scan.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(DiffError, match="not valid JSON"):
        load_report(path)


def test_load_report_reads_a_saved_report(tmp_path):
    path = tmp_path / "scan.json"
    path.write_text(json.dumps(report(SSH)), encoding="utf-8")
    assert load_report(path)["open_ports"][0]["port"] == 22


# ---------------------------------------------------------------- CLI


def write(tmp_path, name, data):
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return str(path)


def test_cli_diff_exit_codes(tmp_path, capsys):
    a = write(tmp_path, "a.json", report(SSH))
    b = write(tmp_path, "b.json", report(SSH, HTTP))
    assert main(["diff", a, a]) == EXIT_OK
    assert main(["diff", a, b, "--no-color"]) == EXIT_CHANGES
    assert "+ web:80  opened" in capsys.readouterr().out


def test_cli_diff_json(tmp_path, capsys):
    a = write(tmp_path, "a.json", report(SSH))
    b = write(tmp_path, "b.json", report(HTTP))
    assert main(["diff", a, b, "--json"]) == EXIT_CHANGES
    data = json.loads(capsys.readouterr().out)
    assert [c["port"] for c in data["opened"]] == [80]
    assert [c["port"] for c in data["closed"]] == [22]


def test_cli_diff_errors(tmp_path, capsys):
    bad = write(tmp_path, "bad.json", {"hello": "world"})
    assert main(["diff", bad, bad]) == EXIT_ERROR
    assert "not a netprobe JSON report" in capsys.readouterr().err
    assert main(["diff", str(tmp_path / "missing.json"), bad]) == EXIT_ERROR
