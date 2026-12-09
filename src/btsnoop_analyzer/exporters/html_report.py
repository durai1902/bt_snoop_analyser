"""Self-contained HTML report. It holds summaries only: no packet bytes and no keys.

Every value is escaped, because device names and similar text come from the air.
"""
from html import escape

from ..analysis.statistics import Statistics
from ..core.reader import DATALINK_NAMES
from ..core.timestamps import format_timestamp
from ..decoders import att
from . import common, identity_export
from .csv_exporter import issue_record

MAX_EVENTS = 500
STYLE = """
body{font:14px/1.45 system-ui,sans-serif;color:#222;margin:2em auto;max-width:1100px;padding:0 1em}
h1{font-size:1.5em}h2{font-size:1.15em;margin-top:2em;border-bottom:1px solid #ccc}
table{border-collapse:collapse;margin:.6em 0;display:block;overflow-x:auto}
th,td{border:1px solid #ddd;padding:3px 8px;text-align:left;vertical-align:top}
th{background:#f3f3f3}td{font-variant-numeric:tabular-nums}
.issue{border-left:4px solid #bbb;padding:0 1em;margin:1em 0}
.Error{border-color:#c62828}.Warning{border-color:#b26a00}.Info{border-color:#257de0}
"""


def _table(headers, rows):
    if not rows:
        return "<p>None in this capture.</p>"
    head = "".join(f"<th>{escape(str(h))}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{escape('' if c is None else str(c))}</td>"
                                    for c in row) + "</tr>" for row in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def _issues(capture, issues):
    if not issues:
        return "<p>No rule matched. This does not prove the traffic is fault free.</p>"
    blocks = []
    for issue in issues:
        r = issue_record(capture, issue)
        related = ", ".join(map(str, r["related_packets"][:30]))
        blocks.append(
            f'<div class="issue {escape(issue.severity)}"><h3>{escape(r["severity"])}: '
            f'{escape(r["title"])}</h3><p>{escape(r["kind"])} · {escape(r["timestamp"])} · '
            f'packet {r["packet"]} · handle {escape(r["handle"] or "-")}</p>'
            f'<p>{escape(r["description"])}</p><p>Evidence</p><ul>'
            + "".join(f"<li>{escape(e)}</li>" for e in r["evidence"])
            + "</ul><p>Recommended debugging steps</p><ul>"
            + "".join(f"<li>{escape(s)}</li>" for s in r["recommended_steps"])
            + f"</ul><p>Related packets: {related}</p></div>")
    return "".join(blocks)


def render(capture, issues, issues_only=False) -> str:
    name = escape(capture.reader.path.name)
    title = f"{'Issue report' if issues_only else 'Analysis report'}: {name}"
    parts = ["<!DOCTYPE html>", '<html lang="en"><head><meta charset="utf-8">',
             f"<title>{title}</title><style>{STYLE}</style></head><body><h1>{title}</h1>",
             "<p>Contains device addresses and names. Timestamps are UTC.</p>"]
    if not issues_only:
        parts += _summary(capture)
    parts += [f"<h2>Detected issues ({len(issues)})</h2>", _issues(capture, issues),
              "</body></html>"]
    return "\n".join(parts)


def _summary(capture):
    reader, analysis = capture.reader, capture.analysis
    tracker = analysis.tracker
    statistics = Statistics(capture)
    when = lambda i: format_timestamp(reader.timestamps[i])  # noqa: E731
    information = [("file", reader.path.name), ("size (bytes)", reader.size),
                   ("datalink", DATALINK_NAMES[reader.datalink]), ("records", len(capture)),
                   ("record errors", len(reader.errors))]
    if valid := capture.valid_range():
        information += [("first record", when(valid[0])), ("last record", when(valid[1])),
                        ("duration (s)", f"{capture.duration:.3f}")]
    parts = ["<h2>Capture information</h2>", _table(("Property", "Value"), information),
             "<h2>Packet statistics</h2>"]
    for method, label in (("hci_types", "HCI type"), ("protocols", "Protocol"),
                          ("att_opcodes", "ATT opcode")):
        table = statistics.table(getattr(statistics, method)(), label, when)
        parts.append(_table(table.headers, [row[1:] for row in table.rows]))
    parts += ["<h2>Connection summary</h2>", _table(
        ("Handle", "Link", "Peer", "Name", "Established", "Disconnected", "Reason", "Packets"),
        [(tracker.label(c.number), c.link, c.peer,
          tracker.devices[c.peer].name if c.peer in tracker.devices else "",
          "before capture" if c.start is None else when(c.start),
          "not seen" if c.end is None else when(c.end), c.reason, len(c.packets))
         for c in tracker.connections])]
    identity = identity_export.rows(capture)
    if identity:
        parts += ["<h2>Device identity</h2>",
                  "<p>Each value with where it came from. Basis: confirmed by discovery, carried "
                  "over from an earlier connection, or inferred from the shape of the value.</p>",
                  _table(("Device", "Name", "Group", "Field", "Value", "Source", "Basis",
                          "Handle", "Packet", "State"),
                         [(r["device"], r["name"], r["group"], r["field"], r["value"],
                           r["source"], r["basis"] or "-", r["handle"] or "-", r["packet"],
                           r["state"]) for r in identity])]
    gatt_rows = []
    for (number, server), db in sorted(analysis.gatt.databases.items()):
        for attribute, packets in sorted(db.operations.items()):
            label = db.label(attribute)
            if not label and server == "peer":
                label = analysis.voice.role(number, attribute)
            gatt_rows.append((tracker.label(number), server, f"0x{attribute:04X}", label,
                              len(packets)))
    unanswered = sum(t.response is None for t in analysis.gatt.transactions)
    parts += ["<h2>GATT summary</h2>",
              f"<p>{len(analysis.gatt.transactions)} request/response transactions, "
              f"{unanswered} unanswered.</p>",
              _table(("Connection", "Server", "Attribute", "UUID / role", "Operations"),
                     gatt_rows)]
    services = [(server, f"0x{a.handle:04X}", a.uuid, a.properties and att.properties_text(
        a.properties)) for (_, server), db in sorted(analysis.gatt.databases.items())
        for kind in ("service", "characteristic") for a in db.of_kind(kind)]
    if services:
        parts.append(_table(("Server", "Handle", "UUID", "Properties"), services))
    events = tracker.events[:MAX_EVENTS]
    parts += ["<h2>Important events</h2>", _table(
        ("Packet", "Timestamp", "Category", "Event"),
        [(e.packet + 1, when(e.packet), e.category, e.text) for e in events])]
    if len(tracker.events) > MAX_EVENTS:
        parts.append(f"<p>First {MAX_EVENTS} of {len(tracker.events)} events.</p>")
    return parts


def export_report(capture, issues, path, issues_only=False):
    text = render(capture, issues, issues_only)
    with common.output(capture, path) as stream:
        stream.write(text)
