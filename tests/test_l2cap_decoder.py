import random
import struct

from conftest import build
from traffic import IN, OUT, acl, connected, disconnected, l2cap, records

from btsnoop_analyzer.analysis import session
from btsnoop_analyzer.core.capture import Capture
from btsnoop_analyzer.decoders import l2cap as decoder
from btsnoop_analyzer.decoders.field import flatten


def load(make_capture, items):
    return Capture(make_capture(build(records(items))))


def test_reassembly_and_field_offsets(make_capture):
    pdu = struct.pack("<HH", 8, 4) + bytes.fromhex("1b2500") + b"ABCDE"
    capture = load(make_capture, [connected(), acl(IN, pdu[:5]), acl(IN, pdu[5:], start=False)])
    assert capture.info(1) == "L2CAP fragment, reassembled in packet 3"
    assert capture.info(2).startswith("Handle Value Notification, handle 0x0025")
    decoded = capture.decode(2)
    assert not decoded.errors and decoded.reassembled == pdu
    value = next(f for f in flatten(decoded.fields) if f.name == "Attribute Value")
    assert value.reassembled
    assert decoded.reassembled[value.offset:value.offset + value.length] == b"ABCDE"


def test_interleaved_directions_reassemble_separately(make_capture):
    pdu = struct.pack("<HH", 3, 4) + bytes.fromhex("1b2500")
    capture = load(make_capture, [
        acl(IN, pdu[:5]), acl(OUT, pdu[:5]), acl(IN, pdu[5:], start=False),
        acl(OUT, pdu[5:], start=False)])
    assert list(capture.analysis.pdus[session.ATT]) == [2, 3]


def test_broken_fragmentation_is_reported(make_capture):
    capture = load(make_capture, [
        acl(IN, b"xx", start=False), acl(IN, struct.pack("<HH", 9, 4)),
        acl(IN, struct.pack("<HH", 1, 4) + b"\x13")])
    assert "without a start" in capture.decode(0).errors[0]
    assert "never completed" in capture.decode(1).errors[0]


def test_disconnection_drops_partial_pdu(make_capture):
    capture = load(make_capture, [
        connected(), acl(IN, struct.pack("<HH", 9, 4)), disconnected(), connected(),
        acl(IN, b"123456789", start=False)])
    assert "without a start" in capture.decode(4).errors[0]


def test_signaling(make_capture):
    request = struct.pack("<BBHHH", 0x02, 1, 4, 0x0019, 0x0041)
    response = struct.pack("<BBHHHHH", 0x03, 1, 8, 0x0050, 0x0041, 0, 0)
    capture = load(make_capture, [
        l2cap(OUT, 1, request), l2cap(IN, 1, response), l2cap(OUT, 0x50, b"\x00\x01")])
    assert capture.info(0) == "Connection Request"
    assert capture.protocol(2) == "AVDTP"
    names = [f.name for f in flatten(capture.decode(1).fields)]
    assert "Destination CID" in names and "Result" in names


def test_random_pdus_never_raise():
    rng = random.Random(2)
    for _ in range(20000):
        payload = rng.randbytes(rng.randint(0, 40))
        data = struct.pack("<HH", len(payload), rng.choice([1, 4, 5, 6, 0x40])) + payload
        fields, _ = decoder.decode(data, 0)
        for f in flatten(fields):
            assert f.offset + f.length <= len(data)
