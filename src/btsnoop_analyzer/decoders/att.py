"""Attribute Protocol decoding."""
from .builder import Builder
from .field import Truncated
from .uuids import describe, uuid_text

OPCODES = {
    0x01: "Error Response", 0x02: "Exchange MTU Request", 0x03: "Exchange MTU Response",
    0x04: "Find Information Request", 0x05: "Find Information Response",
    0x06: "Find By Type Value Request", 0x07: "Find By Type Value Response",
    0x08: "Read By Type Request", 0x09: "Read By Type Response", 0x0A: "Read Request",
    0x0B: "Read Response", 0x0C: "Read Blob Request", 0x0D: "Read Blob Response",
    0x0E: "Read Multiple Request", 0x0F: "Read Multiple Response",
    0x10: "Read By Group Type Request", 0x11: "Read By Group Type Response",
    0x12: "Write Request", 0x13: "Write Response", 0x16: "Prepare Write Request",
    0x17: "Prepare Write Response", 0x18: "Execute Write Request", 0x19: "Execute Write Response",
    0x1B: "Handle Value Notification", 0x1D: "Handle Value Indication",
    0x1E: "Handle Value Confirmation", 0x20: "Read Multiple Variable Request",
    0x21: "Read Multiple Variable Response", 0x23: "Multiple Handle Value Notification",
    0x52: "Write Command", 0xD2: "Signed Write Command",
}
ERRORS = {
    0x01: "Invalid Handle", 0x02: "Read Not Permitted", 0x03: "Write Not Permitted",
    0x04: "Invalid PDU", 0x05: "Insufficient Authentication", 0x06: "Request Not Supported",
    0x07: "Invalid Offset", 0x08: "Insufficient Authorization", 0x09: "Prepare Queue Full",
    0x0A: "Attribute Not Found", 0x0B: "Attribute Not Long",
    0x0C: "Encryption Key Size Too Short", 0x0D: "Invalid Attribute Value Length",
    0x0E: "Unlikely Error", 0x0F: "Insufficient Encryption", 0x10: "Unsupported Group Type",
    0x11: "Insufficient Resources", 0x12: "Database Out Of Sync", 0x13: "Value Not Allowed",
}
# request opcode -> response opcode (an Error Response may replace it)
REQUESTS = {0x02: 0x03, 0x04: 0x05, 0x06: 0x07, 0x08: 0x09, 0x0A: 0x0B, 0x0C: 0x0D, 0x0E: 0x0F,
            0x10: 0x11, 0x12: 0x13, 0x16: 0x17, 0x18: 0x19, 0x20: 0x21, 0x1D: 0x1E}
PROPERTIES = ("Broadcast", "Read", "Write Without Response", "Write", "Notify", "Indicate",
              "Signed Write", "Extended")


def opcode_name(opcode: int) -> str:
    return OPCODES.get(opcode, f"Unknown ATT Opcode 0x{opcode:02X}")


def error_name(code: int) -> str:
    if 0x80 <= code <= 0x9F:
        return "Application Error"
    return ERRORS.get(code, "Common Profile Error" if code >= 0xE0 else "Unknown Error")


def properties_text(value: int) -> str:
    return ", ".join(n for bit, n in enumerate(PROPERTIES) if value >> bit & 1) or "none"


def _uuid(b: Builder, size: int | None = None, name="Attribute Type"):
    offset, raw = b.cursor.take(b.remaining if size is None else size)
    if len(raw) not in (2, 16):
        b.add(name, raw.hex(" "), offset, len(raw), "Invalid UUID length")
        return ""
    text = uuid_text(raw)
    b.add(name, describe(text), offset, len(raw))
    return text


def _range(b):
    b.handle("Starting Handle")
    b.handle("Ending Handle")


def _body(opcode: int, b: Builder):
    if opcode == 0x01:
        b.uint("Request Opcode", 1, lambda n: f"{opcode_name(n)} (0x{n:02X})")
        b.handle()
        b.uint("Error Code", 1, lambda n: f"{error_name(n)} (0x{n:02X})")
    elif opcode in (0x02, 0x03):
        b.uint("MTU")
    elif opcode == 0x04:
        _range(b)
    elif opcode == 0x05:
        fmt = b.uint("Format", 1)
        while b.remaining:
            b.handle()
            _uuid(b, 2 if fmt == 1 else 16, "UUID")
    elif opcode == 0x06:
        _range(b)
        _uuid(b, 2)
        b.raw("Attribute Value")
    elif opcode == 0x07:
        while b.remaining:
            b.handle("Found Handle")
            b.handle("Group End Handle")
    elif opcode in (0x08, 0x10):
        _range(b)
        _uuid(b)
    elif opcode in (0x09, 0x11):
        size = b.uint("Entry Length", 1)
        minimum = 4 if opcode == 0x11 else 2
        while b.remaining:
            if size < minimum:
                raise Truncated(f"invalid entry length {size}")
            end = b.cursor.pos + size
            b.handle()
            if opcode == 0x11:
                b.handle("End Group Handle")
            b.raw("Attribute Value", end - b.cursor.pos)
    elif opcode in (0x0A, 0x12, 0x52, 0x1B, 0x1D, 0xD2):
        b.handle()
        if opcode != 0x0A:
            b.raw("Attribute Value")
    elif opcode == 0x0C:
        b.handle()
        b.uint("Value Offset")
    elif opcode in (0x0B, 0x0D):
        b.raw("Attribute Value")
    elif opcode == 0x0E or opcode == 0x20:
        while b.remaining:
            b.handle()
    elif opcode in (0x16, 0x17):
        b.handle()
        b.uint("Value Offset")
        b.raw("Part Attribute Value")
    elif opcode == 0x18:
        b.uint("Flags", 1)
    if b.remaining:
        b.raw("Remaining Bytes")


def decode(data: bytes, start: int, end: int):
    """Return (fields, errors) for the ATT PDU in data[start:end]."""
    b = Builder(data, start, end)
    errors = []
    try:
        opcode = b.uint("Opcode", 1, lambda n: f"{opcode_name(n)} (0x{n:02X})")
        _body(opcode, b)
    except Truncated as exc:
        errors.append(f"ATT truncated: {exc}")
    return b.fields, errors


def handle_of(pdu: bytes) -> int:
    """Attribute handle carried by this PDU, else -1."""
    if len(pdu) >= 3 and pdu[0] in (0x0A, 0x0C, 0x12, 0x16, 0x17, 0x1B, 0x1D, 0x52, 0xD2):
        return int.from_bytes(pdu[1:3], "little")
    if len(pdu) >= 4 and pdu[0] == 0x01:
        return int.from_bytes(pdu[2:4], "little")
    return -1


def value_of(pdu: bytes) -> bytes:
    if not pdu:
        return b""
    if pdu[0] in (0x12, 0x1B, 0x1D, 0x52, 0xD2):
        return pdu[3:]
    if pdu[0] in (0x0B, 0x0D):
        return pdu[1:]
    if pdu[0] in (0x16, 0x17):
        return pdu[5:]
    return b""
