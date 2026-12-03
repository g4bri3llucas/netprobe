import pytest

from netprobe.ports import TOP_PORTS, PortSpecError, parse_ports


def test_single_port():
    assert parse_ports("22") == [22]


def test_list_and_range_are_sorted_and_unique():
    assert parse_ports("443, 22,20-22") == [20, 21, 22, 443]


def test_top_ports():
    assert parse_ports("top5") == sorted(TOP_PORTS[:5])
    assert len(parse_ports("top100")) == 100


def test_top_ports_list_has_no_duplicates():
    assert len(TOP_PORTS) == len(set(TOP_PORTS)) == 100


def test_all_ports():
    ports = parse_ports("all")
    assert ports[0] == 1
    assert ports[-1] == 65535
    assert len(ports) == 65535


def test_mixed_tokens():
    assert parse_ports("top1,8080") == [80, 8080]


@pytest.mark.parametrize("spec", ["", "0", "65536", "abc", "100-10", "top0", "top101", "1-x"])
def test_invalid_specs(spec):
    with pytest.raises(PortSpecError):
        parse_ports(spec)
