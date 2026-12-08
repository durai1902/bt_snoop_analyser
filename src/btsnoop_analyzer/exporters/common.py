"""Shared record building and safe file writing for the exporters."""
import os
from contextlib import contextmanager
from pathlib import Path

from ..core.timestamps import format_timestamp
from ..decoders import hci
from ..decoders.field import flatten
from .redaction import redact

PROGRESS_STEP = 1000


class ExportCancelled(Exception):
    pass


@contextmanager
def output(capture, path, newline=None):
    """Write via a temporary file so a failed export never leaves a partial one."""
    path = Path(path)
    if path.exists() and path.samefile(capture.reader.path):
        raise ValueError("Refusing to overwrite the capture being analysed")
    partial = path.with_name(path.name + ".part")
    try:
        with open(partial, "w", encoding="utf-8", newline=newline) as stream:
            yield stream
        os.replace(partial, path)
    finally:
        partial.unlink(missing_ok=True)


def tick(progress, done, total):
    """progress(done, total) returns False to cancel."""
    if progress and done % PROGRESS_STEP == 0 and progress(done, total) is False:
        raise ExportCancelled


def record(capture, i, include_keys=False, mask_values=False) -> dict:
    data, pdu, _ = redact(capture, i, mask_values, mask_keys=not include_keys)
    handle = capture.analysis.connection[i]
    source, destination = capture.endpoints(i)
    return {
        "number": i + 1,
        "timestamp": format_timestamp(capture.reader.timestamps[i]),
        "relative": round(capture.relative(i), 6),
        "delta": round(capture.delta(i), 6),
        "direction": "in" if capture.received(i) else "out",
        "hci_type": hci.type_name(capture.types[i]),
        "protocol": capture.protocol(i),
        "handle": (f"0x{capture.analysis.tracker.connections[handle].handle:04X}"
                   if handle >= 0 else ""),
        "source": source,
        "destination": destination,
        "length": len(data),
        "info": capture.info(i),
        "bytes": data.hex(" "),
        "_data": data,
        "_pdu": pdu,
    }


def field_tree(capture, i, data, pdu, include_keys) -> tuple[list, list]:
    """Decode the (possibly masked) bytes into JSON-ready dictionaries."""
    decoded = capture.decode_bytes(i, data, pdu)
    if not include_keys:
        for f in flatten(decoded.fields):
            if f.sensitive:
                f.value = "<masked>"

    def convert(f):
        buffer = decoded.reassembled if f.reassembled else data
        raw = buffer[f.offset:f.offset + f.length].hex(" ")
        if f.sensitive and not include_keys:
            raw = "<masked>"
        entry = {"name": f.name, "value": f.value, "offset": f.offset, "length": f.length,
                 "raw": raw}
        if f.reassembled:
            entry["reassembled"] = True
        if f.children:
            entry["fields"] = [convert(c) for c in f.children]
        return entry

    return [convert(f) for f in decoded.fields], decoded.errors
