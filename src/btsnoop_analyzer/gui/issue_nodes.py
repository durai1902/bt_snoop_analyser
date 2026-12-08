"""The Issue Analysis tree branch and per-connection troubleshooting nodes."""
from textwrap import wrap

from ..analysis.issues import CATEGORIES, ERROR, INFO, WARNING
from ..core.timestamps import format_timestamp
from . import packet_table as pt
from .content import Listing, Packets, Rows


def _when(view, packet):
    return format_timestamp(view.capture.reader.timestamps[packet], view.options.local_time)


MAX_NODES = 100  # per category; the category table always lists every finding


def _handle(view, issue):
    if issue.connection is not None:
        return view.capture.analysis.tracker.label(issue.connection)
    return "" if issue.handle is None else f"0x{issue.handle:04X}"


def rows(view, issues):
    return Rows(("Severity", "Kind", "Issue", "Packet", "Timestamp", "Handle"), [
        (i.packet, i.severity, i.kind, i.title, i.packet + 1, _when(view, i.packet),
         _handle(view, i)) for i in issues])


def detail(view, issue):
    handle = _handle(view, issue) or "-"
    related = ", ".join(str(i + 1) for i in issue.related[:30])
    if len(issue.related) > 30:
        related += f" … ({len(issue.related)} in total)"
    return Listing([
        issue.title, "",
        f"severity           {issue.severity}",
        f"kind               {issue.kind}",
        f"timestamp          {_when(view, issue.packet)}",
        f"packet             {issue.packet + 1}",
        f"connection handle  {handle}",
        f"related packets    {related}", "",
        "Description", *(f"  {line}" for line in wrap(issue.description, 90)), "",
        "Evidence", *(f"  - {line}" for line in issue.evidence), "",
        "Recommended debugging steps", *(f"  - {line}" for line in issue.steps)])


def add_issue(view, parent, issue):
    node = view._node(parent, f"[{issue.severity}] {issue.title}", detail(view, issue),
                      folder=True)
    view._node(node, f"Related Packets ({len(issue.related)})",
               Packets(issue.related, pt.PACKET_COLUMNS), folder=False)


def build(view, root):
    issues = view.issues
    counts = ", ".join(f"{n} {name.lower()}" for name in (ERROR, WARNING, INFO)
                       if (n := sum(i.severity == name for i in issues)))
    parent = view._node(root, f"Issue Analysis ({counts or 'nothing found'})",
                        rows(view, issues) if issues else Listing(
                            ["No rule matched. This does not prove the traffic is fault free."]))
    for category, title in CATEGORIES.items():
        matching = [i for i in issues if i.category == category]
        if matching:
            node = view._node(parent, f"{title} ({len(matching)})", rows(view, matching))
            for issue in matching[:MAX_NODES]:
                add_issue(view, node, issue)
            if len(matching) > MAX_NODES:
                view._node(node, f"{len(matching) - MAX_NODES} more: see the table of this "
                           "category", rows(view, matching[MAX_NODES:]), folder=False)
    return parent
