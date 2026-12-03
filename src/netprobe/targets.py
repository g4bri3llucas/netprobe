"""Parsing and expansion of scan targets (IPs, CIDRs, ranges and hostnames)."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from pathlib import Path

DEFAULT_MAX_HOSTS = 65_536

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
)

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class TargetError(ValueError):
    """Raised when a target specification is invalid."""


def _expand_network(spec: str, max_hosts: int) -> list[str]:
    try:
        network = ipaddress.ip_network(spec, strict=False)
    except ValueError:
        raise TargetError(f"invalid network: {spec!r}") from None

    if network.num_addresses > max_hosts:
        raise TargetError(f"{spec} has {network.num_addresses} addresses (limit is {max_hosts})")
    if network.num_addresses <= 2:
        return [str(ip) for ip in network]
    return [str(ip) for ip in network.hosts()]


def _expand_range(spec: str, max_hosts: int) -> list[str]:
    start_text, end_text = spec.split("-", 1)
    start = ipaddress.ip_address(start_text)

    try:
        if end_text.isdigit() and start.version == 4:
            prefix = start_text.rsplit(".", 1)[0]
            end = ipaddress.ip_address(f"{prefix}.{end_text}")
        else:
            end = ipaddress.ip_address(end_text)
    except ValueError:
        raise TargetError(f"invalid range end: {spec!r}") from None

    if start.version != end.version:
        raise TargetError(f"range mixes IPv4 and IPv6: {spec!r}")
    if int(start) > int(end):
        raise TargetError(f"range start is greater than end: {spec!r}")

    size = int(end) - int(start) + 1
    if size > max_hosts:
        raise TargetError(f"{spec} has {size} addresses (limit is {max_hosts})")
    return [str(ipaddress.ip_address(int(start) + i)) for i in range(size)]


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def _expand_one(spec: str, max_hosts: int) -> list[str]:
    if "/" in spec:
        return _expand_network(spec, max_hosts)
    if _is_ip(spec):
        return [str(ipaddress.ip_address(spec))]
    if "-" in spec and _is_ip(spec.split("-", 1)[0]):
        return _expand_range(spec, max_hosts)
    is_numeric_tld = spec.rstrip(".").rsplit(".", 1)[-1].isdigit()
    if _HOSTNAME_RE.match(spec) and not is_numeric_tld:
        return [spec.rstrip(".").lower()]
    raise TargetError(f"invalid target: {spec!r}")


def read_target_file(path: str | Path) -> list[str]:
    """Read one target per line, ignoring blank lines and # comments."""
    specs = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            specs.append(line)
    return specs


def _parse_excludes(excludes: Iterable[str]) -> list[IPNetwork]:
    networks = []
    for spec in excludes:
        try:
            networks.append(ipaddress.ip_network(spec.strip(), strict=False))
        except ValueError:
            raise TargetError(f"invalid exclude (use IP or CIDR): {spec!r}") from None
    return networks


def _is_excluded(host: str, networks: list[IPNetwork]) -> bool:
    if not _is_ip(host):
        return False
    ip = ipaddress.ip_address(host)
    return any(ip in net for net in networks)


def expand_targets(
    specs: Iterable[str],
    excludes: Iterable[str] = (),
    max_hosts: int = DEFAULT_MAX_HOSTS,
) -> list[str]:
    """Expand target specifications into a de-duplicated list of hosts.

    Each spec may be an IP, a CIDR ("10.0.0.0/24"), a range ("10.0.0.1-20" or
    "10.0.0.1-10.0.0.20"), a hostname, or "@file.txt" to read specs from a file.
    Order is preserved and duplicates are removed.
    """
    exclude_nets = _parse_excludes(excludes)
    seen: set[str] = set()
    result: list[str] = []

    for spec in specs:
        spec = spec.strip()
        if not spec:
            continue
        sub_specs = read_target_file(spec[1:]) if spec.startswith("@") else [spec]

        for sub_spec in sub_specs:
            for host in _expand_one(sub_spec, max_hosts):
                if host in seen or _is_excluded(host, exclude_nets):
                    continue
                seen.add(host)
                result.append(host)
                if len(result) > max_hosts:
                    raise TargetError(f"too many targets (limit is {max_hosts})")

    if not result:
        raise TargetError("no targets to scan")
    return result
