"""Builders for synthetic HCI traffic."""
import struct

OUT, IN = 0, 1


def event(code, params):
    return (3, bytes([4, code, len(params)]) + params)


def connected(handle=0x40, status=0, peer="665544332211"):
    return event(0x3E, bytes([1, status]) + struct.pack("<H", handle) + bytes([0, 0])
                 + bytes.fromhex(peer) + struct.pack("<HHHB", 24, 0, 200, 0))


def disconnected(handle=0x40, reason=0x13):
    return event(0x05, bytes([0]) + struct.pack("<H", handle) + bytes([reason]))


def acl(direction, data, handle=0x40, start=True):
    flags = (2 if direction == IN else 0) if start else 1
    return (direction, b"\x02" + struct.pack("<HH", handle | flags << 12, len(data)) + data)


def l2cap(direction, cid, payload, handle=0x40):
    return acl(direction, struct.pack("<HH", len(payload), cid) + payload, handle)


def att(direction, hex_text, handle=0x40):
    return l2cap(direction, 4, bytes.fromhex(hex_text), handle)


def records(items, step=1000):
    return [(flags, n * step, data) for n, (flags, data) in enumerate(items)]
