"""Masking of secrets before anything leaves the application.

Secret bytes are zeroed in a copy of the packet and every exported value is then
derived from that copy. The rules are explicit lists of the messages that carry
secrets; they deliberately do not depend on how completely a decoder labels them.
Vendor-specific commands and events are opaque and are NOT masked.
"""
from ..analysis import session
from ..decoders import hci

# command opcode -> parameter bytes that are not secret
COMMANDS = {
    0x040B: 6,  # Link Key Request Reply
    0x040D: 6,  # PIN Code Request Reply
    0x0430: 6, 0x0445: 6,  # Remote OOB (Extended) Data Request Reply
    0x0C11: 1,  # Write Stored Link Key
    0x2017: 0,  # LE Encrypt
    0x2019: 2,  # LE Enable Encryption
    0x201A: 2,  # LE Long Term Key Request Reply
    0x2027: 7,  # LE Add Device To Resolving List
}
RETURNS = {0x0C57: 1, 0x0C7D: 1, 0x2017: 1, 0x2018: 1}  # OOB data, LE Encrypt, LE Rand
EVENTS = {0x15: 1, 0x18: 6}  # Return Link Keys, Link Key Notification
LE_EVENTS = {0x05: 3, 0x09: 2}  # LTK Request, DHKey Complete
SMP_SECRET = (0x03, 0x04, 0x06, 0x07, 0x08, 0x0A)  # confirm, random and distributed keys
# ATT opcode -> PDU bytes kept when attribute values are masked
ATT_VALUES = {0x06: 7, 0x09: 2, 0x0B: 1, 0x0D: 1, 0x0F: 1, 0x12: 3, 0x16: 5, 0x17: 5, 0x1B: 3,
              0x1D: 3, 0x21: 1, 0x23: 1, 0x52: 3, 0xD2: 3}


def _zero_from(data: bytes, start: int) -> bytes:
    if start >= len(data):
        return data
    return data[:start] + bytes(len(data) - start)


def _hci_keep(ptype, body) -> int | None:
    """Offset in the body from which a command or event is secret, else None."""
    if ptype == hci.COMMAND and len(body) >= 2:
        keep = COMMANDS.get(int.from_bytes(body[:2], "little"))
        return None if keep is None else 3 + keep
    if ptype == hci.EVENT and body:
        if body[0] == 0x0E and len(body) >= 5:
            keep = RETURNS.get(int.from_bytes(body[3:5], "little"))
            return None if keep is None else 5 + keep
        if body[0] == 0x3E and len(body) >= 3:
            keep = LE_EVENTS.get(body[2])
        else:
            keep = EVENTS.get(body[0])
        return None if keep is None else 2 + keep
    return None


def _pdu_keep(analysis, last, mask_values, mask_keys) -> int | None:
    """Offset in the L2CAP PDU completed by packet `last` from which it is masked."""
    kind, opcode = analysis.kind[last], analysis.opcode[last]
    if mask_keys and kind == session.SMP and opcode in SMP_SECRET:
        return 5
    if mask_values and kind == session.ATT and opcode in ATT_VALUES:
        return 4 + ATT_VALUES[opcode]
    if mask_values and kind == session.OTHER:
        return 4
    return None


def redact(capture, i, mask_values=False, mask_keys=True) -> tuple[bytes, bytes, bool]:
    """Return (record data, reassembled PDU or b"", whether anything was masked)."""
    data, ptype, a = capture.data(i), capture.types[i], capture.analysis
    body_start = len(data) - len(capture.body(i))
    reassembled = a.pdu(i) if i in a.fragments else b""
    safe, safe_pdu = data, reassembled
    keep = _hci_keep(ptype, data[body_start:]) if mask_keys else None
    if keep is not None:
        safe = _zero_from(data, body_start + keep)
    elif ptype == hci.ACL:
        body = data[body_start:]
        continuation = len(body) > 1 and (body[1] >> 4) & 3 == 1
        last = a.fragment_of.get(i, i)
        complete = a.kind[last] not in (session.NO_PDU, session.FRAGMENT)
        keep = _pdu_keep(a, last, mask_values, mask_keys) if complete else None
        unknown = not complete and (continuation or a.kind[i] == session.FRAGMENT)
        if unknown and (mask_keys or mask_values):
            safe = _zero_from(data, body_start + 4)  # unknown content: mask all of it
        elif keep is not None:
            if last in a.fragments:  # pieces of a secret PDU: mask each whole fragment
                safe = _zero_from(data, body_start + (4 if i != a.fragments[last][0] else 8))
                safe_pdu = _zero_from(reassembled, keep)
            else:
                safe = _zero_from(data, body_start + 4 + keep)
    return safe, safe_pdu, safe != data or safe_pdu != reassembled
