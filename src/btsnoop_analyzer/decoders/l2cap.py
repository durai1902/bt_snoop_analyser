"""L2CAP basic header, signaling commands and ATT/SMP dispatch."""
from . import att, smp
from .builder import Builder
from .field import Field, Truncated

CID_ATT, CID_SMP, CID_SMP_BREDR = 0x0004, 0x0006, 0x0007
SIGNALING_CIDS = (0x0001, 0x0005)
CIDS = {1: "L2CAP Signaling", 2: "Connectionless", 4: "Attribute Protocol",
        5: "LE L2CAP Signaling", 6: "Security Manager", 7: "BR/EDR Security Manager"}
SIGNALS = {
    0x01: "Command Reject", 0x02: "Connection Request", 0x03: "Connection Response",
    0x04: "Configuration Request", 0x05: "Configuration Response",
    0x06: "Disconnection Request", 0x07: "Disconnection Response", 0x08: "Echo Request",
    0x09: "Echo Response", 0x0A: "Information Request", 0x0B: "Information Response",
    0x12: "Connection Parameter Update Request", 0x13: "Connection Parameter Update Response",
    0x14: "LE Credit Based Connection Request", 0x15: "LE Credit Based Connection Response",
    0x16: "Flow Control Credit", 0x17: "Credit Based Connection Request",
    0x18: "Credit Based Connection Response", 0x19: "Credit Based Reconfigure Request",
    0x1A: "Credit Based Reconfigure Response",
}
PSMS = {0x0001: "SDP", 0x0003: "RFCOMM", 0x000F: "BNEP", 0x0011: "HID Control",
        0x0013: "HID Interrupt", 0x0017: "AVCTP", 0x0019: "AVDTP", 0x001B: "AVCTP Browsing",
        0x001F: "ATT", 0x0025: "OTS", 0x0027: "EATT"}
_LAYOUTS = {  # signal code -> 16-bit parameter names
    0x01: ("Reason",),
    0x02: ("PSM", "Source CID"),
    0x03: ("Destination CID", "Source CID", "Result", "Status"),
    0x04: ("Destination CID", "Flags"),
    0x05: ("Source CID", "Flags", "Result"),
    0x06: ("Destination CID", "Source CID"),
    0x07: ("Destination CID", "Source CID"),
    0x0A: ("Info Type",),
    0x0B: ("Info Type", "Result"),
    0x12: ("Interval Min", "Interval Max", "Peripheral Latency", "Timeout Multiplier"),
    0x13: ("Result",),
    0x14: ("SPSM", "Source CID", "MTU", "MPS", "Initial Credits"),
    0x15: ("Destination CID", "MTU", "MPS", "Initial Credits", "Result"),
    0x16: ("CID", "Credits"),
    0x17: ("SPSM", "MTU", "MPS", "Initial Credits"),
    0x18: ("MTU", "MPS", "Initial Credits", "Result"),
}


def signal_name(code: int) -> str:
    return SIGNALS.get(code, f"Unknown Signaling Command 0x{code:02X}")


def channel_name(cid: int) -> str:
    return CIDS.get(cid, "Dynamic Channel" if cid >= 0x40 else "Reserved Channel")


def _signaling(data, start, end):
    fields, errors = [], []
    b = Builder(data, start, end)
    try:
        while b.remaining:
            first = b.cursor.pos
            command = Builder(data, first, end)
            code = command.uint("Code", 1, lambda n: f"{signal_name(n)} (0x{n:02X})")
            command.uint("Identifier", 1)
            length = command.uint("Length")
            command.cursor.end = command.cursor.pos + length
            if command.cursor.end > end:
                errors.append(f"Signaling length {length} exceeds the PDU")
                command.cursor.end = end
            for name in _LAYOUTS.get(code, ()):
                if command.remaining < 2:
                    break
                command.uint(name)
            if command.remaining:
                command.raw("Data")
            b.cursor.take(command.cursor.end - first)
            fields.append(Field(signal_name(code), "", first, command.cursor.end - first,
                                children=command.fields))
    except Truncated as exc:
        errors.append(f"L2CAP signaling truncated: {exc}")
    return fields, errors


def decode(data: bytes, start: int, protocol_hint: str = ""):
    """Decode the L2CAP PDU starting at data[start]. Returns (fields, errors)."""
    b = Builder(data, start)
    errors = []
    try:
        length = b.uint("Length")
        cid = b.uint("Channel ID", 2, lambda n: f"0x{n:04X} ({channel_name(n)})")
    except Truncated as exc:
        return [Field("L2CAP", "truncated header", start, len(data) - start, children=b.fields)], [
            f"L2CAP truncated: {exc}"]
    payload = b.cursor.pos
    end = min(payload + length, len(data))
    if payload + length != len(data):
        errors.append(f"L2CAP length {length} does not match {len(data) - payload} bytes present")
    layer = Field("L2CAP", f"CID 0x{cid:04X}, {length} bytes", start, end - start, children=b.fields)
    fields = [layer]
    if cid == CID_ATT:
        inner, more = att.decode(data, payload, end)
        title = "ATT"
    elif cid in (CID_SMP, CID_SMP_BREDR):
        inner, more = smp.decode(data, payload, end)
        title = "SMP"
    elif cid in SIGNALING_CIDS:
        inner, more = _signaling(data, payload, end)
        title = "L2CAP Signaling"
    else:
        b.cursor.end = end
        if b.remaining:
            b.raw("Payload", description=f"{protocol_hint} payload not decoded".strip())
        return fields, errors
    if inner:
        value = inner[0].value if title != "L2CAP Signaling" else inner[0].name
        fields.append(Field(title, value, payload, end - payload, children=inner))
    else:
        errors.append(f"Empty {title} PDU")
    return fields, errors + more
