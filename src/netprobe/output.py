"""Scan reports and how to show them: terminal table, JSON, CSV and Markdown."""

from __future__ import annotations

import csv
import ipaddress
import json
from dataclasses import asdict, dataclass, field
from typing import TextIO

from netprobe import __version__
from netprobe.scanner import PortResult

FORMATS = ("json", "csv", "md")


@dataclass(slots=True)
class ScanReport:
    targets: list[str]
    hosts_scanned: int
    port_spec: str
    started_at: str
    finished_at: str
    duration_s: float
    counts: dict[str, int]
    open_ports: list[PortResult] = field(default_factory=list)
    tool: str = f"netprobe {__version__}"


def sort_key(result: PortResult) -> tuple[int, int, int]:
    """Order by IP numerically (so 10.0.0.9 < 10.0.0.10), then by port."""
    ip = ipaddress.ip_address(result.ip)
    return ip.version, int(ip), result.port


def result_to_dict(result: PortResult) -> dict:
    data = asdict(result)
    data["state"] = result.state.value
    return data


def report_to_dict(report: ScanReport) -> dict:
    data = asdict(report)
    data["open_ports"] = [result_to_dict(r) for r in report.open_ports]
    return data


# ---------------------------------------------------------------- small formatters


def version_text(result: PortResult) -> str:
    return " ".join(part for part in (result.product, result.version) if part)


def tls_text(result: PortResult) -> str:
    tls = result.tls
    if tls is None:
        return ""
    if tls.version is None:
        return "refused"
    text = f"{tls.version} {'trusted' if tls.trusted else 'UNTRUSTED'}"
    if tls.days_left is not None:
        text += f" {tls.days_left}d"
    return text


def issues_of(result: PortResult) -> tuple[str, ...]:
    return result.tls.issues if result.tls else ()


# ---------------------------------------------------------------- JSON


def write_json(report: ScanReport, out: TextIO) -> None:
    json.dump(report_to_dict(report), out, indent=2, ensure_ascii=False)
    out.write("\n")


# ---------------------------------------------------------------- CSV

# fmt: off
CSV_COLUMNS = (
    "host", "ip", "port", "service", "product", "version", "latency_ms",
    "tls_version", "tls_trusted", "tls_subject", "tls_not_after", "issues", "banner",
)
# fmt: on


def csv_safe(value: object) -> str:
    """Stop spreadsheet apps from running a cell as a formula (CSV injection).

    A hostile server could send a banner like '=HYPERLINK("http://evil")'.
    Prefixing with a quote makes Excel/LibreOffice show it as plain text.
    """
    text = "" if value is None else str(value)
    if text.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + text
    return text


def write_csv(report: ScanReport, out: TextIO) -> None:
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    for r in report.open_ports:
        tls = r.tls
        row = (
            r.host,
            r.ip,
            r.port,
            r.service,
            r.product,
            r.version,
            r.latency_ms,
            tls.version if tls else None,
            tls.trusted if tls else None,
            tls.subject if tls else None,
            tls.not_after if tls else None,
            "; ".join(issues_of(r)),
            r.banner,
        )
        writer.writerow([csv_safe(value) for value in row])


# ---------------------------------------------------------------- Markdown


def md_safe(value: object) -> str:
    """Keep a value from breaking the Markdown table it sits in."""
    text = "" if value is None else str(value)
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("`", "\\`")


def write_markdown(report: ScanReport, out: TextIO) -> None:
    c = report.counts
    out.write("# netprobe scan report\n\n")
    out.write(f"- **Targets:** {md_safe(', '.join(report.targets))}\n")
    out.write(f"- **Ports:** {md_safe(report.port_spec)}\n")
    out.write(f"- **Started:** {report.started_at} ({report.duration_s}s)\n")
    out.write(
        f"- **Result:** {c.get('open', 0)} open, {c.get('closed', 0)} closed, "
        f"{c.get('filtered', 0)} filtered\n\n"
    )
    if not report.open_ports:
        out.write("No open ports found.\n")
        return

    out.write("| Host | Port | Service | Version | TLS | Banner |\n")
    out.write("|---|---:|---|---|---|---|\n")
    for r in report.open_ports:
        cells = (r.host, r.port, r.service, version_text(r), tls_text(r), r.banner)
        out.write("| " + " | ".join(md_safe(cell) for cell in cells) + " |\n")

    issues = [(r, issue) for r in report.open_ports for issue in issues_of(r)]
    if issues:
        out.write("\n## Issues\n\n")
        for r, issue in issues:
            out.write(f"- `{r.host}:{r.port}` {md_safe(issue)}\n")


WRITERS = {"json": write_json, "csv": write_csv, "md": write_markdown}


# ---------------------------------------------------------------- terminal table

GREEN, YELLOW, RED, DIM, RESET = "\033[32m", "\033[33m", "\033[31m", "\033[2m", "\033[0m"


def _paint(text: str, color: str, enabled: bool) -> str:
    return f"{color}{text}{RESET}" if enabled and text and color else text


def render_table(report: ScanReport, color: bool = False, banner_width: int = 50) -> str:
    """Build the human-readable table shown at the end of a scan."""
    headers = ("HOST", "PORT", "SERVICE", "VERSION", "TLS", "BANNER")
    rows = []
    for r in report.open_ports:
        banner = r.banner or ""
        if len(banner) > banner_width:
            banner = banner[: banner_width - 3] + "..."
        rows.append((r.host, str(r.port), r.service or "?", version_text(r), tls_text(r), banner))

    # Widths are measured on plain text; colors are added afterwards so the
    # invisible escape codes don't throw the alignment off.
    widths = [max(len(row[i]) for row in [headers, *rows]) for i in range(len(headers))]
    lines = ["  ".join(h.ljust(w) for h, w in zip(headers, widths, strict=True)).rstrip()]
    for row in rows:
        colors = ["", GREEN, "", "", "", DIM]
        if "UNTRUSTED" in row[4] or row[4] == "refused":
            colors[4] = RED
        # Paint the text only and pad outside the escape codes, so that empty
        # cells stay empty and trailing spaces can still be trimmed.
        cells = [
            _paint(cell, c, color) + " " * (w - len(cell))
            for cell, c, w in zip(row, colors, widths, strict=True)
        ]
        lines.append("  ".join(cells).rstrip())

    if not rows:
        lines = ["No open ports found."]

    issues = [(r, issue) for r in report.open_ports for issue in issues_of(r)]
    if issues:
        lines.append("")
        lines.append(_paint("Issues:", YELLOW, color))
        lines.extend(f"  {r.host}:{r.port}  {issue}" for r, issue in issues)

    c = report.counts
    lines.append("")
    lines.append(
        f"{report.hosts_scanned} host(s), ports {report.port_spec} in {report.duration_s}s: "
        f"{c.get('open', 0)} open, {c.get('closed', 0)} closed, {c.get('filtered', 0)} filtered"
    )
    return "\n".join(lines)
