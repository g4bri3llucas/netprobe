"""Parsing of port specifications such as "22,80,8000-8100" or "top100"."""

from __future__ import annotations

MIN_PORT = 1
MAX_PORT = 65_535

# fmt: off
TOP_PORTS: tuple[int, ...] = (
    80, 443, 22, 21, 23, 25, 53, 110, 111, 135,
    139, 143, 445, 993, 995, 1723, 3306, 3389, 5900, 8080,
    8443, 8000, 8888, 1433, 5432, 6379, 27017, 9200, 5000, 3000,
    587, 465, 389, 636, 88, 161, 179, 199, 554, 631,
    873, 990, 1025, 1026, 1027, 1028, 1029, 1110, 1720, 1755,
    1900, 2000, 2001, 2049, 2121, 2717, 3128, 3986, 4899, 5009,
    5051, 5060, 5101, 5190, 5357, 5631, 5666, 5800, 6000, 6001,
    6646, 7070, 8008, 8009, 8081, 9100, 9999, 10000, 32768, 49152,
    49153, 49154, 49155, 49156, 49157, 7, 9, 13, 26, 37,
    79, 81, 106, 113, 119, 144, 427, 444, 513, 514,
)
# fmt: on


class PortSpecError(ValueError):
    """Raised when a port specification is invalid."""


def _to_port(text: str) -> int:
    try:
        port = int(text)
    except ValueError:
        raise PortSpecError(f"not a number: {text!r}") from None
    if not MIN_PORT <= port <= MAX_PORT:
        raise PortSpecError(f"port out of range ({MIN_PORT}-{MAX_PORT}): {port}")
    return port


def _parse_token(token: str) -> list[int]:
    lowered = token.lower()

    if lowered in ("all", "-"):
        return list(range(MIN_PORT, MAX_PORT + 1))

    if lowered.startswith("top"):
        count_text = lowered[3:]
        if not count_text.isdigit() or not 1 <= int(count_text) <= len(TOP_PORTS):
            raise PortSpecError(f"use top1 to top{len(TOP_PORTS)}, got {token!r}")
        return list(TOP_PORTS[: int(count_text)])

    if "-" in token:
        start_text, end_text = token.split("-", 1)
        start, end = _to_port(start_text), _to_port(end_text)
        if start > end:
            raise PortSpecError(f"range start is greater than end: {token!r}")
        return list(range(start, end + 1))

    return [_to_port(token)]


def parse_ports(spec: str) -> list[int]:
    """Turn a port specification into a sorted list of unique ports.

    Accepted tokens, separated by commas (they can be mixed):
      - single port:  "22"
      - range:        "8000-8100"
      - top N:        "top100"
      - every port:   "all" or "-"

    >>> parse_ports("443,22,20-21")
    [20, 21, 22, 443]
    """
    tokens = [t.strip() for t in spec.split(",") if t.strip()]
    if not tokens:
        raise PortSpecError("empty port specification")

    ports: set[int] = set()
    for token in tokens:
        ports.update(_parse_token(token))
    return sorted(ports)
