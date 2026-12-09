"""HCI command, event, ACL, SCO and ISO decoding. Never raises on bad input."""
from ..analysis.identity import appearance_text, company_text, product_version
from . import hci_params as P
from .field import Cursor, Decoded, Field, Truncated
from .hci_names import COMPANIES, error_name, event_name, opcode_name

COMMAND, ACL, SCO, EVENT, ISO = 1, 2, 3, 4, 5
TYPE_NAMES = {COMMAND: "Command", ACL: "ACL", SCO: "SCO", EVENT: "Event", ISO: "ISO"}
PB_NAMES = {0: "First non-flushable", 1: "Continuation", 2: "First flushable", 3: "Complete PDU"}


def type_name(ptype: int) -> str:
    return TYPE_NAMES.get(ptype, f"Unknown 0x{ptype:02X}")


def classify(ptype: int, body: bytes) -> tuple[int, int]:
    """Cheap (code, connection handle) extraction for indexing; -1 when absent."""
    if ptype == COMMAND and len(body) >= 2:
        return int.from_bytes(body[:2], "little"), -1
    if ptype == EVENT and body:
        if body[0] == 0x3E and len(body) >= 3:
            return 0x3E00 | body[2], -1
        return body[0], -1
    if ptype in (ACL, SCO, ISO) and len(body) >= 2:
        return -1, int.from_bytes(body[:2], "little") & 0x0FFF
    return -1, -1


def length_error(ptype: int, body: bytes) -> str:
    """Cheap header-length check used while indexing; "" when consistent."""
    if ptype not in TYPE_NAMES:
        return f"Unknown HCI packet type 0x{ptype:02X}"
    header, size = {COMMAND: (3, 1), EVENT: (2, 1), ACL: (4, 2), SCO: (3, 1), ISO: (4, 2)}[ptype]
    if len(body) < header:
        return f"{TYPE_NAMES[ptype]} header truncated"
    declared = int.from_bytes(body[header - size:header], "little")
    if ptype == ISO:
        declared &= 0x3FFF
    if declared != len(body) - header:
        return f"Declared length {declared} does not match {len(body) - header} bytes present"
    return ""


def summary(ptype: int, body: bytes) -> str:
    code, handle = classify(ptype, body)
    if ptype == COMMAND and code >= 0:
        return opcode_name(code)
    if ptype == EVENT and code >= 0:
        text = event_name(code)
        if code == 0x0E and len(body) >= 5:
            text += f" ({opcode_name(int.from_bytes(body[3:5], 'little'))})"
        elif code == 0x0F and len(body) >= 6:
            text += f" ({opcode_name(int.from_bytes(body[4:6], 'little'))}): {error_name(body[2])}"
        return text
    if handle >= 0:
        return f"{type_name(ptype)} data, handle 0x{handle:04X}, {len(body)} bytes"
    return f"{type_name(ptype)} packet, {len(body)} bytes"


def _format(raw: bytes, kind: str) -> str:
    number = int.from_bytes(raw, "little")
    match kind:
        case "status" | "reason":
            return f"{error_name(number)} (0x{number:02X})"
        case "handle":
            return f"0x{number & 0x0FFF:04X}"
        case "opcode":
            return f"{opcode_name(number)} (0x{number:04X})"
        case "addr":
            return ":".join(f"{b:02X}" for b in reversed(raw))
        case "name":
            return raw.split(b"\0")[0].decode("utf-8", "replace")
        case "rssi":
            return f"{int.from_bytes(raw, 'little', signed=True)} dBm"
        case "interval":
            return f"{number * 1.25:g} ms"
        case "slot":
            return f"{number * 0.625:g} ms"
        case "timeout":
            return f"{number * 10} ms"
        case "bytes" | "key":
            return raw.hex(" ")
    return f"{number} (0x{number:0{len(raw) * 2}X})"


def _take(cursor, out, name, size, kind="u", description=""):
    offset, raw = cursor.take(size or cursor.remaining)
    out.append(Field(name, _format(raw, kind), offset, len(raw), description, kind == "key"))
    return int.from_bytes(raw, "little")


def _layout(cursor, out, layout):
    for name, size, kind in layout:
        _take(cursor, out, name, size, kind)


def _rest(cursor, out, name="Remaining Parameters"):
    if cursor.remaining:
        _take(cursor, out, name, 0, "bytes", "Not decoded")


def _ad_structures(cursor, out, length, eir=False):
    """Advertising data: length, type, value triplets."""
    end = cursor.pos + length
    while cursor.pos < end:
        start, size = cursor.take(1)
        if size[0] == 0:
            break
        _, block = cursor.take(size[0])
        ad_type, value = block[0], block[1:]
        number = int.from_bytes(value[:2], "little")
        if ad_type in (0x08, 0x09):
            name, text = "Local Name", value.decode("utf-8", "replace")
        elif ad_type == 0x19 and len(value) >= 2:
            name, text = "Appearance", appearance_text(number)
        elif ad_type == 0xFF and len(value) >= 2:
            name = "Manufacturer Specific Data"
            text = f"company {company_text(number, COMPANIES)}, data {value[2:].hex(' ')}"
        elif eir and ad_type == 0x10 and len(value) == 8:  # in LE advertising this is the TK
            name = "Device ID"
            source, vendor, product, version = (int.from_bytes(value[n:n + 2], "little")
                                                for n in (0, 2, 4, 6))
            text = (f"source {source}, vendor 0x{vendor:04X}, product 0x{product:04X}, "
                    f"version {product_version(version)}")
        else:
            name, text = f"AD Type 0x{ad_type:02X}", value.hex(" ")
        out.append(Field(name, text, start, size[0] + 1))


def _command(cursor, out):
    opcode = _take(cursor, out, "Opcode", 2, "opcode",)
    out[-1].description = f"OGF 0x{opcode >> 10:02X}, OCF 0x{opcode & 0x3FF:04X}"
    length = _take(cursor, out, "Parameter Length", 1)
    params = Cursor(cursor.data, cursor.pos, min(cursor.pos + length, cursor.end))
    if length != cursor.remaining:
        yield f"Parameter length {length} does not match {cursor.remaining} bytes present"
    if opcode in P.COMMANDS:
        _layout(params, out, P.COMMANDS[opcode])
    elif opcode in (0x2008, 0x2009):
        _ad_structures(params, out, _take(params, out, "Data Length", 1))
        _rest(params, out, "Padding")
    elif opcode in (0x2037, 0x2038):
        _take(params, out, "Advertising Handle", 1)
        _take(params, out, "Operation", 1)
        _take(params, out, "Fragment Preference", 1)
        _ad_structures(params, out, _take(params, out, "Data Length", 1))
    _rest(params, out)


def _advertising_reports(cursor, out):
    for n in range(_take(cursor, out, "Number of Reports", 1)):
        start, report = cursor.pos, []
        _take(cursor, report, "Event Type", 1)
        _layout(cursor, report, (("Address Type", 1, "u"), ("Address", 6, "addr")))
        _ad_structures(cursor, report, _take(cursor, report, "Data Length", 1))
        _take(cursor, report, "RSSI", 1, "rssi")
        out.append(Field(f"Report {n + 1}", report[2].value, start, cursor.pos - start,
                         children=report))


def _extended_reports(cursor, out):
    for n in range(_take(cursor, out, "Number of Reports", 1)):
        start, report = cursor.pos, []
        _take(cursor, report, "Event Type", 2)
        _layout(cursor, report, (("Address Type", 1, "u"), ("Address", 6, "addr"),
                                 ("Primary PHY", 1, "u"), ("Secondary PHY", 1, "u"),
                                 ("Advertising SID", 1, "u"), ("TX Power", 1, "u"),
                                 ("RSSI", 1, "rssi"), ("Periodic Advertising Interval", 2, "u"),
                                 ("Direct Address Type", 1, "u"), ("Direct Address", 6, "addr")))
        _ad_structures(cursor, report, _take(cursor, report, "Data Length", 1))
        out.append(Field(f"Report {n + 1}", report[2].value, start, cursor.pos - start,
                         children=report))


def _event(cursor, out):
    code = _take(cursor, out, "Event Code", 1)
    out[-1].value = f"{event_name(code)} (0x{code:02X})"
    length = _take(cursor, out, "Parameter Length", 1)
    params = Cursor(cursor.data, cursor.pos, min(cursor.pos + length, cursor.end))
    if length != cursor.remaining:
        yield f"Parameter length {length} does not match {cursor.remaining} bytes present"
    if code == 0x0E:
        _take(params, out, "Num HCI Command Packets", 1)
        opcode = _take(params, out, "Command Opcode", 2, "opcode")
        if opcode in P.RETURNS:
            _layout(params, out, P.RETURNS[opcode])
        elif params.remaining:
            _take(params, out, "Status", 1, "status")
        _rest(params, out, "Return Parameters")
    elif code == 0x0F:
        _take(params, out, "Status", 1, "status")
        _take(params, out, "Num HCI Command Packets", 1)
        _take(params, out, "Command Opcode", 2, "opcode")
    elif code == 0x13:
        for _ in range(_take(params, out, "Number of Handles", 1)):
            _take(params, out, "Connection Handle", 2, "handle")
            _take(params, out, "Completed Packets", 2)
    elif code == 0x3E:
        sub = _take(params, out, "Subevent Code", 1)
        out[-1].value = f"{event_name(0x3E00 | sub)} (0x{sub:02X})"
        if sub == 0x02:
            _advertising_reports(params, out)
        elif sub == 0x0D:
            _extended_reports(params, out)
        else:
            _layout(params, out, P.LE_EVENTS.get(sub, ()))
    elif code == 0x2F:
        _layout(params, out, P.INQUIRY_RESULT_EIR)
        _ad_structures(params, out, params.remaining, eir=True)
    else:
        _layout(params, out, P.EVENTS.get(code, ()))
    _rest(params, out)


def _data_packet(ptype, cursor, out):
    start, raw = cursor.take(2)
    word = int.from_bytes(raw, "little")
    out.append(Field("Connection Handle", f"0x{word & 0x0FFF:04X}", start, 2))
    if ptype == ACL:
        pb, bc = (word >> 12) & 3, word >> 14
        out.append(Field("Packet Boundary Flag", f"{PB_NAMES[pb]} ({pb})", start + 1, 1, "Bits 12-13"))
        out.append(Field("Broadcast Flag", str(bc), start + 1, 1, "Bits 14-15"))
        length = _take(cursor, out, "Data Total Length", 2)
        label = "L2CAP Payload"
    elif ptype == SCO:
        out.append(Field("Packet Status Flag", str((word >> 12) & 3), start + 1, 1, "Bits 12-13"))
        length = _take(cursor, out, "Data Total Length", 1)
        label = "SCO Data"
    else:
        out.append(Field("PB Flag", str((word >> 12) & 3), start + 1, 1, "Bits 12-13"))
        out.append(Field("Timestamp Flag", str((word >> 14) & 1), start + 1, 1, "Bit 14"))
        length = _take(cursor, out, "ISO Data Load Length", 2) & 0x3FFF
        label = "ISO Data Load"
    if length != cursor.remaining:
        yield f"Data length {length} does not match {cursor.remaining} bytes present"
    if cursor.remaining:
        _take(cursor, out, label, 0, "bytes")


def decode(ptype: int, data: bytes, has_indicator: bool = True) -> Decoded:
    cursor = Cursor(data)
    fields, errors = [], []
    if not data:
        return Decoded([], ["Empty packet"])
    if has_indicator:
        cursor.take(1)
        fields.append(Field("HCI Packet Type", f"{type_name(ptype)} (0x{ptype:02X})", 0, 1))
    start, body = cursor.pos, []
    try:
        if ptype == COMMAND:
            errors.extend(_command(cursor, body))
        elif ptype == EVENT:
            errors.extend(_event(cursor, body))
        elif ptype in (ACL, SCO, ISO):
            errors.extend(_data_packet(ptype, cursor, body))
        else:
            errors.append(f"Unknown HCI packet type 0x{ptype:02X}")
    except Truncated as exc:
        errors.append(f"Truncated: {exc}")
    if body:
        fields.append(Field(f"HCI {type_name(ptype)}", summary(ptype, data[start:]), start,
                            len(data) - start, children=body))
    return Decoded(fields, errors)
