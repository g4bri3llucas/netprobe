"""Compare two JSON scan reports: which ports opened, closed or changed."""

from __future__ import annotations

import ipaddress
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from netprobe.ports import PortSpecError, parse_ports
from netprobe.services import safe_text

# A report file is read whole, so refuse anything absurdly large up front.
MAX_REPORT_BYTES = 50 * 1024 * 1024

# Fields compared for a port that is open in both scans, as (label, path in the JSON).
# The banner is left out on purpose: it often carries dates or session ids and
# would flag a change on every run. A real upgrade shows up in product/version.
COMPARED_FIELDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("service", ("service",)),
    ("product", ("product",)),
    ("version", ("version",)),
    ("tls version", ("tls", "version")),
    ("tls trusted", ("tls", "trusted")),
    ("tls subject", ("tls", "subject")),
    ("tls issuer", ("tls", "issuer")),
    ("tls expires", ("tls", "not_after")),
)


class DiffError(ValueError):
    """Raised when a file is not a netprobe JSON report."""


@dataclass(slots=True, frozen=True)
class FieldChange:
    field: str
    old: Any
    new: Any


@dataclass(slots=True)
class PortChange:
    host: str
    ip: str
    port: int
    old: dict | None = None
    new: dict | None = None
    changes: list[FieldChange] = field(default_factory=list)


@dataclass(slots=True)
class ReportDiff:
    old_started: str
    new_started: str
    opened: list[PortChange] = field(default_factory=list)
    closed: list[PortChange] = field(default_factory=list)
    changed: list[PortChange] = field(default_factory=list)
    # Open before, but the new scan never looked at that port.
    unscanned: list[PortChange] = field(default_factory=list)
    unchanged: int = 0
    warnings: list[str] = field(default_factory=list)

    @property
    def has_changes(self) -> bool:
        return bool(self.opened or self.closed or self.changed)


# ---------------------------------------------------------------- loading


def _check_port_entry(entry: object, where: str) -> dict:
    if not isinstance(entry, dict):
        raise DiffError(f"{where}: expected an object")
    for key in ("host", "ip"):
        if not isinstance(entry.get(key), str):
            raise DiffError(f"{where}: missing or invalid {key!r}")
    port = entry.get("port")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65_535:
        raise DiffError(f"{where}: missing or invalid 'port'")
    try:
        ipaddress.ip_address(entry["ip"])
    except ValueError:
        raise DiffError(f"{where}: invalid ip {entry['ip']!r}") from None
    if entry.get("tls") is not None and not isinstance(entry["tls"], dict):
        raise DiffError(f"{where}: 'tls' must be an object")
    return entry


def parse_report(data: object, name: str = "report") -> dict:
    """Check that `data` looks like the JSON written by `netprobe scan -o x.json`."""
    if not isinstance(data, dict) or not isinstance(data.get("open_ports"), list):
        raise DiffError(f"{name} is not a netprobe JSON report (no 'open_ports' list)")
    for i, entry in enumerate(data["open_ports"]):
        _check_port_entry(entry, f"{name}: open_ports[{i}]")
    return data


def load_report(path: str | Path) -> dict:
    path = Path(path)
    if path.stat().st_size > MAX_REPORT_BYTES:
        raise DiffError(f"{path} is too large to be a scan report")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise DiffError(f"{path} is not valid JSON: {exc}") from None
    except UnicodeDecodeError:
        raise DiffError(f"{path} is not a UTF-8 text file") from None
    return parse_report(data, str(path))


# ---------------------------------------------------------------- comparing


def _get(entry: dict, path: tuple[str, ...]) -> Any:
    value: Any = entry
    for key in path:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value


def _issues(entry: dict) -> list[str]:
    issues = _get(entry, ("tls", "issues"))
    if not isinstance(issues, list):
        return []
    return [str(issue) for issue in issues]


def compare_ports(old: dict, new: dict) -> list[FieldChange]:
    """List what differs between two entries for the same host and port."""
    changes = [
        FieldChange(label, _get(old, path), _get(new, path))
        for label, path in COMPARED_FIELDS
        if _get(old, path) != _get(new, path)
    ]
    # Issues are compared as sets, one change per issue that appeared or went away.
    old_issues, new_issues = _issues(old), _issues(new)
    changes += [FieldChange("issue", None, i) for i in new_issues if i not in old_issues]
    changes += [FieldChange("issue", i, None) for i in old_issues if i not in new_issues]
    return changes


def _scope(report: dict) -> frozenset[int] | None:
    """The ports a report covered, or None if its port spec can't be read."""
    spec = report.get("port_spec")
    if not isinstance(spec, str):
        return None
    try:
        return frozenset(parse_ports(spec))
    except PortSpecError:
        return None


def _key(entry: dict) -> tuple[str, int]:
    # Keyed by the name the user typed, not the IP: a hostname behind a CDN can
    # resolve to another address on each run, and that is not a port change.
    return entry["host"], entry["port"]


def _order(change: PortChange) -> tuple[int, int, str, int]:
    ip = ipaddress.ip_address(change.ip)
    return ip.version, int(ip), change.host, change.port


def diff_reports(old: dict, new: dict) -> ReportDiff:
    """Compare two parsed reports (see load_report)."""
    result = ReportDiff(
        old_started=str(old.get("started_at", "?")),
        new_started=str(new.get("started_at", "?")),
    )
    old_ports = {_key(e): e for e in old["open_ports"]}
    new_ports = {_key(e): e for e in new["open_ports"]}
    new_scope = _scope(new)

    if old.get("targets") != new.get("targets"):
        result.warnings.append("the two scans had different targets")
    if old.get("port_spec") != new.get("port_spec"):
        result.warnings.append(
            f"the two scans covered different ports "
            f"({old.get('port_spec')!r} vs {new.get('port_spec')!r})"
        )
    if new_scope is None:
        result.warnings.append("can't read the new scan's port spec; every missing port is closed")

    for key, entry in new_ports.items():
        before = old_ports.get(key)
        if before is None:
            result.opened.append(PortChange(entry["host"], entry["ip"], entry["port"], new=entry))
            continue
        changes = compare_ports(before, entry)
        if changes:
            change = PortChange(entry["host"], entry["ip"], entry["port"], before, entry, changes)
            result.changed.append(change)
        else:
            result.unchanged += 1

    for key, entry in old_ports.items():
        if key in new_ports:
            continue
        change = PortChange(entry["host"], entry["ip"], entry["port"], old=entry)
        if new_scope is not None and entry["port"] not in new_scope:
            result.unscanned.append(change)
        else:
            result.closed.append(change)

    for bucket in (result.opened, result.closed, result.changed, result.unscanned):
        bucket.sort(key=_order)
    return result


def diff_to_dict(diff: ReportDiff) -> dict:
    data = asdict(diff)
    data["has_changes"] = diff.has_changes
    return data


# ---------------------------------------------------------------- terminal output

GREEN, YELLOW, RED, DIM, RESET = "\033[32m", "\033[33m", "\033[31m", "\033[2m", "\033[0m"


def _paint(text: str, color: str, enabled: bool) -> str:
    return f"{color}{text}{RESET}" if enabled else text


def _show(value: Any) -> str:
    """Values come from report files that may have been tampered with: sanitize them."""
    if value is None or value == "":
        return "-"
    return safe_text(str(value).encode("utf-8", errors="replace"), max_len=80)


def _summary(entry: dict) -> str:
    parts = [_get(entry, ("service",)), _get(entry, ("product",)), _get(entry, ("version",))]
    text = " ".join(_show(p) for p in parts if p)
    return text or "?"


def _where(change: PortChange) -> str:
    return f"{_show(change.host)}:{change.port}"


def render_diff(diff: ReportDiff, color: bool = False) -> str:
    lines = [f"comparing {_show(diff.old_started)} -> {_show(diff.new_started)}"]
    lines += [_paint(f"warning: {w}", YELLOW, color) for w in diff.warnings]
    lines.append("")

    for change in diff.opened:
        lines.append(_paint(f"+ {_where(change)}  opened  {_summary(change.new)}", GREEN, color))
    for change in diff.closed:
        lines.append(_paint(f"- {_where(change)}  closed  {_summary(change.old)}", RED, color))
    for change in diff.changed:
        lines.append(_paint(f"~ {_where(change)}  changed", YELLOW, color))
        for fc in change.changes:
            if fc.field == "issue" and fc.old is None:
                lines.append(f"    + issue: {_show(fc.new)}")
            elif fc.field == "issue":
                lines.append(f"    - issue: {_show(fc.old)}")
            else:
                lines.append(f"    {fc.field}: {_show(fc.old)} -> {_show(fc.new)}")
    for change in diff.unscanned:
        lines.append(_paint(f"? {_where(change)}  not scanned this time", DIM, color))

    if not diff.has_changes:
        lines.append("No changes.")
    lines.append("")
    lines.append(
        f"{len(diff.opened)} opened, {len(diff.closed)} closed, {len(diff.changed)} changed, "
        f"{diff.unchanged} unchanged"
        + (f", {len(diff.unscanned)} not rescanned" if diff.unscanned else "")
    )
    return "\n".join(lines)
