import pytest

from netprobe.targets import TargetError, expand_targets


def test_single_ip():
    assert expand_targets(["10.0.0.1"]) == ["10.0.0.1"]


def test_cidr_skips_network_and_broadcast():
    hosts = expand_targets(["192.168.1.0/30"])
    assert hosts == ["192.168.1.1", "192.168.1.2"]


def test_cidr_32_returns_the_address():
    assert expand_targets(["10.0.0.5/32"]) == ["10.0.0.5"]


def test_short_range():
    assert expand_targets(["10.0.0.1-3"]) == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]


def test_full_range_crossing_octet():
    assert expand_targets(["10.0.0.255-10.0.1.1"]) == ["10.0.0.255", "10.0.1.0", "10.0.1.1"]


def test_ipv6():
    assert expand_targets(["::1"]) == ["::1"]


def test_hostname_is_kept_and_lowercased():
    assert expand_targets(["Scanme.Nmap.org"]) == ["scanme.nmap.org"]


def test_hostname_with_hyphen_is_not_a_range():
    assert expand_targets(["my-server.local"]) == ["my-server.local"]


def test_duplicates_removed_and_order_kept():
    assert expand_targets(["10.0.0.2", "10.0.0.1-2"]) == ["10.0.0.2", "10.0.0.1"]


def test_excludes():
    hosts = expand_targets(["10.0.0.0/29"], excludes=["10.0.0.2", "10.0.0.4/31"])
    assert hosts == ["10.0.0.1", "10.0.0.3", "10.0.0.6"]


def test_target_file(tmp_path):
    file = tmp_path / "targets.txt"
    file.write_text("# lab hosts\n10.0.0.1\n\n10.0.0.2  # db\n", encoding="utf-8")
    assert expand_targets([f"@{file}"]) == ["10.0.0.1", "10.0.0.2"]


def test_max_hosts_limit():
    with pytest.raises(TargetError):
        expand_targets(["10.0.0.0/16"], max_hosts=1000)


@pytest.mark.parametrize(
    "spec", ["999.1.1.1", "10.0.0.5-1", "10.0.0.1-abc", "bad_host!", "10.0.0.0/33"]
)
def test_invalid_targets(spec):
    with pytest.raises(TargetError):
        expand_targets([spec])


def test_everything_excluded_is_an_error():
    with pytest.raises(TargetError):
        expand_targets(["10.0.0.1"], excludes=["10.0.0.0/24"])
