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


def pnp(source=1, vendor=0x057A, product=0x00C8, version=0x0304):
    return struct.pack("<BHHH", source, vendor, product, version)


def characteristic(uuid, declaration, value_handle):
    """Read By Type request for declarations, and a response listing one characteristic."""
    entry = struct.pack("<HBHH", declaration, 0x02, value_handle, uuid)
    return [att(OUT, "0801" + "00ffff" + "0328"), att(IN, "0907" + entry.hex())]


def read(handle, value, handle_conn=0x40):
    return [att(OUT, f"0a{handle & 255:02x}{handle >> 8:02x}"), att(IN, "0b" + value.hex())]


def adv_data(*structures):
    """structures: (AD type, value bytes)."""
    return b"".join(bytes([len(v) + 1, t]) + v for t, v in structures)


def extended_report(data, peer="665544332211", address_type=0, announced=None):
    """LE Extended Advertising Report event (subevent 0x0D) with one report."""
    header = struct.pack("<HB", 0x0013, address_type) + bytes.fromhex(peer) + bytes(
        [1, 0, 0, 0x7F, 0xC0]) + struct.pack("<HB", 0, 0) + bytes(6)
    length = len(data) if announced is None else announced
    return event(0x3E, bytes([0x0D, 1]) + header + bytes([length]) + data)


def legacy_report(data, peer="665544332211"):
    return event(0x3E, bytes([2, 1, 0, 0]) + bytes.fromhex(peer)
                 + bytes([len(data)]) + data + bytes([0xC0]))
