import random

from btsnoop_analyzer.decoders import hci


def flat(fields):
    for f in fields:
        yield f
        yield from flat(f.children)


def decode(hex_text):
    data = bytes.fromhex(hex_text)
    decoded = hci.decode(data[0], data)
    return {f.name: f for f in flat(decoded.fields)}, decoded.errors


def test_enhanced_connection_complete():
    fields, errors = decode("043e1f0a0000020000665544332211" + "00" * 12 + "27000000f40100")
    assert not errors
    assert fields["Connection Handle"].value == "0x0200"
    assert fields["Peer Address"].value == "11:22:33:44:55:66"
    assert fields["Connection Interval"].value == "48.75 ms"
    assert fields["Supervision Timeout"].value == "5000 ms"


def test_disconnection_complete():
    fields, errors = decode("04050400400013")
    assert not errors
    assert fields["Reason"].value.startswith("Remote User Terminated")


def test_keys_are_marked_sensitive():
    fields, errors = decode("0119201c" + "4000" + "00" * 8 + "0000" + "ab" * 16)
    assert not errors
    assert fields["Long Term Key"].sensitive
    assert not fields["Connection Handle"].sensitive


def test_unknown_opcode_and_event():
    fields, errors = decode("01fffb02aabb")
    assert not errors and "Unknown Command 0xFBFF" in fields["Opcode"].value
    fields, errors = decode("049901aa")
    assert not errors and "Unknown Event 0x99" in fields["Event Code"].value


def test_acl_header_and_bad_length():
    fields, errors = decode("0200220400aabb")
    assert fields["Connection Handle"].value == "0x0200"
    assert fields["Packet Boundary Flag"].value.endswith("(2)")
    assert errors


def test_random_input_never_raises_and_offsets_stay_in_bounds():
    rng = random.Random(1)
    for _ in range(20000):
        data = bytes([rng.randint(0, 6)]) + rng.randbytes(rng.randint(0, 40))
        if rng.random() < 0.5 and len(data) > 3:
            data = bytes([4, rng.choice([3, 5, 14, 15, 19, 62])]) + data[2:]
        for f in flat(hci.decode(data[0], data).fields):
            assert 0 <= f.offset and f.offset + f.length <= len(data)
        hci.summary(data[0], data[1:])
