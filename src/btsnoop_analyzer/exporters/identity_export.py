"""Device identity facts as a table: HTML report, CSV and JSON.

Serial numbers are not secrets but identify a unit. They go wherever device names already
go, which is these exports and the HTML report (both say so); the issue exports omit them.
"""
import csv
import json

from ..analysis.identity import MULTI
from . import common
from .csv_exporter import safe

FIELDS = ("device", "name", "side", "group", "field", "value", "raw", "source", "basis",
          "handle", "packet", "state")


def rows(capture) -> list[dict]:
    """One row per distinct value; older values of a changed field are marked "earlier"."""
    result = []
    for device in capture.analysis.tracker.devices.values():
        for group, _ in device.identity.groups():
            facts = [f for f in device.identity.facts if f.group == group]
            for fact in facts:
                later = [f for f in facts if f.name == fact.name and f.packet > fact.packet]
                result.append({
                    "device": device.address, "name": device.name,
                    "side": "local" if device.local else "remote", "group": group,
                    "field": fact.name, "value": fact.value, "raw": fact.raw,
                    "source": fact.source, "basis": fact.basis,
                    "handle": "" if fact.handle is None else f"0x{fact.handle:04X}",
                    "packet": fact.packet + 1,
                    "state": "earlier" if later and (group, fact.name) not in MULTI
                    else "newest"})
    return result


def export_csv(capture, path):
    with common.output(capture, path, newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(FIELDS)
        for row in rows(capture):
            writer.writerow([safe(row[name]) for name in FIELDS])


def export_json(capture, path):
    with common.output(capture, path) as stream:
        json.dump(rows(capture), stream, indent=2)
