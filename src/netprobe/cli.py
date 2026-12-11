"""Command-line interface: `netprobe scan ...` and `netprobe diff ...`."""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import os
import sys
import time
from collections import Counter
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

from netprobe import __version__
from netprobe.diff import diff_reports, diff_to_dict, load_report, render_diff
from netprobe.output import FORMATS, WRITERS, ScanReport, render_table, sort_key
from netprobe.ports import PortSpecError, parse_ports
from netprobe.scanner import PortState, ResolveError, ScanConfig, resolve_host, scan
from netprobe.targets import DEFAULT_MAX_HOSTS, TargetError, expand_targets

# Like diff(1): 0 = nothing changed, 1 = changes found, 2 = error.
EXIT_OK, EXIT_CHANGES, EXIT_ERROR, EXIT_INTERRUPTED = 0, 1, 2, 130

LEGAL_NOTE = "Only scan systems you own or have explicit written permission to test."


# ---------------------------------------------------------------- argument parsing


def _positive(kind: type) -> Callable[[str], float]:
    def convert(text: str):
        try:
            value = kind(text)
        except ValueError:
            raise argparse.ArgumentTypeError(f"not a number: {text!r}") from None
        if value <= 0:
            raise argparse.ArgumentTypeError(f"must be greater than zero: {text!r}")
        return value

    return convert


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netprobe",
        description="Asynchronous TCP port scanner with service and TLS fingerprinting.",
        epilog=LEGAL_NOTE,
    )
    parser.add_argument("--version", action="version", version=f"netprobe {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    s = commands.add_parser(
        "scan",
        help="scan hosts for open TCP ports",
        description="Scan hosts for open TCP ports and identify what runs on them.",
        epilog=f"examples:\n  netprobe scan 192.168.0.0/24 -p top100\n"
        f"  netprobe scan scanme.nmap.org -p 22,80,443 -o report.json\n\n{LEGAL_NOTE}",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    s.add_argument(
        "targets",
        nargs="+",
        metavar="TARGET",
        help="IP, CIDR (10.0.0.0/24), range (10.0.0.1-20), hostname or @file.txt",
    )
    s.add_argument("-p", "--ports", default="top100", help="e.g. 22,80,8000-8100, top100 or all")
    s.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="IP/CIDR",
        help="never scan these addresses (repeatable)",
    )
    s.add_argument(
        "-t",
        "--timeout",
        type=_positive(float),
        default=1.0,
        help="seconds to wait for each connection (default: 1.0)",
    )
    s.add_argument(
        "-c",
        "--concurrency",
        type=_positive(int),
        default=500,
        help="connections in flight at once (default: 500)",
    )
    s.add_argument(
        "--rate", type=_positive(float), metavar="N", help="at most N new connections per second"
    )
    s.add_argument("--retries", type=int, default=1, help="extra tries for filtered ports")
    s.add_argument("--no-banners", action="store_true", help="skip banner grabbing")
    s.add_argument("--no-tls", action="store_true", help="skip TLS inspection")
    s.add_argument("--cafile", help="extra CA bundle to trust when checking certificates")
    s.add_argument(
        "--max-hosts",
        type=_positive(int),
        default=DEFAULT_MAX_HOSTS,
        help=f"refuse to scan more hosts than this (default: {DEFAULT_MAX_HOSTS})",
    )
    s.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        help="save the report; format comes from the extension (.json/.csv/.md)",
    )
    s.add_argument("--format", choices=FORMATS, help="force the report format")
    s.add_argument("-q", "--quiet", action="store_true", help="no progress, no table")
    s.add_argument("--no-color", action="store_true", help="plain text output")
    s.set_defaults(handler=cmd_scan)

    d = commands.add_parser(
        "diff",
        help="compare two JSON scan reports",
        description="Show which ports opened, closed or changed between two JSON reports.\n"
        "Exit status: 0 if nothing changed, 1 if something did, 2 on error.",
        epilog="example:\n  netprobe diff scans/monday.json scans/tuesday.json",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    d.add_argument("old", metavar="OLD.json", help="the earlier report")
    d.add_argument("new", metavar="NEW.json", help="the later report")
    d.add_argument("--json", action="store_true", help="print the differences as JSON")
    d.add_argument("--no-color", action="store_true", help="plain text output")
    d.set_defaults(handler=cmd_diff)
    return parser


# ---------------------------------------------------------------- scan command


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


async def resolve_targets(hosts: list[str], excludes: list[str]) -> list[tuple[str, str]]:
    """Turn hostnames into (host, ip) pairs, dropping failures and excluded IPs."""
    names = [h for h in hosts if not _is_ip(h)]  # IPs need no DNS lookup
    answers = await asyncio.gather(*(resolve_host(n) for n in names), return_exceptions=True)
    resolved = dict(zip(names, answers, strict=True))
    excluded = [ipaddress.ip_network(e, strict=False) for e in excludes]

    pairs = []
    for host in hosts:
        ip = resolved.get(host, host)
        if isinstance(ip, ResolveError):
            print(f"warning: {ip}", file=sys.stderr)
            continue
        if isinstance(ip, BaseException):
            raise ip
        if any(ipaddress.ip_address(ip) in net for net in excluded):
            continue
        pairs.append((host, ip))
    return pairs


class Progress:
    """A single self-updating line on stderr, redrawn at most 10 times a second."""

    def __init__(self, total: int, enabled: bool) -> None:
        self.total, self.enabled = total, enabled
        self.done = self.open = 0
        self._last_draw = 0.0

    def update(self, state: PortState) -> None:
        self.done += 1
        self.open += state is PortState.OPEN
        now = time.monotonic()
        if self.enabled and (now - self._last_draw > 0.1 or self.done == self.total):
            self._last_draw = now
            print(f"\r  {self.done}/{self.total} probed, {self.open} open", end="", file=sys.stderr)

    def finish(self) -> None:
        if self.enabled:
            print("\r" + " " * 60 + "\r", end="", file=sys.stderr)


async def run_scan(args: argparse.Namespace) -> ScanReport:
    ports = parse_ports(args.ports)
    hosts = expand_targets(args.targets, excludes=args.exclude, max_hosts=args.max_hosts)
    pairs = await resolve_targets(hosts, args.exclude)
    if not pairs:
        raise TargetError("no target could be resolved")

    config = ScanConfig(
        timeout=args.timeout,
        concurrency=args.concurrency,
        retries=max(args.retries, 0),
        rate=args.rate,
        grab_banners=not args.no_banners,
        inspect_tls=not args.no_tls,
        cafile=args.cafile,
    )
    progress = Progress(len(pairs) * len(ports), enabled=not args.quiet and sys.stderr.isatty())
    counts: Counter[str] = Counter()
    open_ports = []

    started, clock = datetime.now(timezone.utc), time.perf_counter()
    try:
        async for result in scan(pairs, ports, config):
            counts[result.state.value] += 1
            progress.update(result.state)
            if result.state is PortState.OPEN:
                open_ports.append(result)
    finally:
        progress.finish()

    return ScanReport(
        targets=list(args.targets),
        hosts_scanned=len(pairs),
        port_spec=args.ports,
        started_at=started.isoformat(timespec="seconds"),
        finished_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        duration_s=round(time.perf_counter() - clock, 2),
        counts={state.value: counts[state.value] for state in PortState},
        open_ports=sorted(open_ports, key=sort_key),
    )


def _report_format(args: argparse.Namespace) -> str | None:
    if args.format:
        return args.format
    if not args.output:
        return None
    suffix = Path(args.output).suffix.lower().lstrip(".")
    if suffix == "markdown":
        suffix = "md"
    if suffix not in FORMATS:
        raise ValueError(f"can't tell the format of {args.output!r}; use --format")
    return suffix


def _use_color(args: argparse.Namespace) -> bool:
    # NO_COLOR is a common convention: https://no-color.org
    return not args.no_color and "NO_COLOR" not in os.environ and sys.stdout.isatty()


def cmd_scan(args: argparse.Namespace) -> int:
    report_format = _report_format(args)
    report = asyncio.run(run_scan(args))

    if not args.quiet:
        print(render_table(report, color=_use_color(args)))
    if args.output:
        path = Path(args.output)
        with path.open("w", encoding="utf-8", newline="") as out:
            WRITERS[report_format](report, out)
        if not args.quiet:
            print(f"report saved to {path}", file=sys.stderr)
    return EXIT_OK


# ---------------------------------------------------------------- diff command


def cmd_diff(args: argparse.Namespace) -> int:
    diff = diff_reports(load_report(args.old), load_report(args.new))
    if args.json:
        json.dump(diff_to_dict(diff), sys.stdout, indent=2, ensure_ascii=False)
        print()
    else:
        print(render_diff(diff, color=_use_color(args)))
    return EXIT_CHANGES if diff.has_changes else EXIT_OK


# ---------------------------------------------------------------- entry point


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.handler(args)
    except (TargetError, PortSpecError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return EXIT_INTERRUPTED
