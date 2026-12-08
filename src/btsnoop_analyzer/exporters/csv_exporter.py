import csv

from ..analysis.statistics import GRIDS, Statistics
from ..core.timestamps import format_timestamp
from . import common

PACKET_FIELDS = ("number", "timestamp", "relative", "delta", "direction", "hci_type",
                 "protocol", "handle", "source", "destination", "length", "info", "bytes")
ISSUE_FIELDS = ("severity", "kind", "category", "title", "timestamp", "packet", "handle",
                "related_packets", "description", "evidence", "recommended_steps")


def safe(value):
    """Stop spreadsheet programs treating captured text (device names) as formulas."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def export_packets(capture, packets, path, include_keys=False, mask_values=False, progress=None):
    with common.output(capture, path, newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(PACKET_FIELDS)
        for n, i in enumerate(packets):
            common.tick(progress, n, len(packets))
            row = common.record(capture, int(i), include_keys, mask_values)
            writer.writerow([safe(row[name]) for name in PACKET_FIELDS])


def statistics_tables(capture):
    statistics = Statistics(capture)
    when = lambda i: format_timestamp(capture.reader.timestamps[i])  # noqa: E731
    for title, (method, label) in GRIDS.items():
        yield title, statistics.table(getattr(statistics, method)(), label, when)


def export_statistics(capture, path):
    with common.output(capture, path, newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(("table", "item", "count", "percent", "bytes_in", "bytes_out",
                         "first_seen", "last_seen"))
        for title, table in statistics_tables(capture):
            for row in table.rows:
                writer.writerow([title, *(safe(v) for v in row[1:])])


def issue_record(capture, issue) -> dict:
    return {
        "severity": issue.severity, "kind": issue.kind, "category": issue.category,
        "title": issue.title,
        "timestamp": format_timestamp(capture.reader.timestamps[issue.packet]),
        "packet": issue.packet + 1,
        "handle": "" if issue.handle is None else f"0x{issue.handle:04X}",
        "related_packets": [i + 1 for i in issue.related],
        "description": issue.description, "evidence": issue.evidence,
        "recommended_steps": issue.steps,
    }


def export_issues(capture, issues, path):
    with common.output(capture, path, newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(ISSUE_FIELDS)
        for issue in issues:
            row = issue_record(capture, issue)
            row["related_packets"] = " ".join(map(str, row["related_packets"]))
            row["evidence"] = " | ".join(row["evidence"])
            row["recommended_steps"] = " | ".join(row["recommended_steps"])
            writer.writerow([safe(row[name]) for name in ISSUE_FIELDS])
