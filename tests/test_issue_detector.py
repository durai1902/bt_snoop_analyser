import struct

from conftest import build
from traffic import IN, OUT, acl, att, connected, disconnected, event, l2cap, records

from btsnoop_analyzer.analysis.issues import ERROR, HEURISTIC, PROTOCOL_ERROR, detect
from btsnoop_analyzer.core.capture import Capture


def run(make_capture, items, step=100_000):
    found = detect(Capture(make_capture(build(records(items, step)))))
    return {i.title: i for i in found}


def test_clean_traffic_has_no_findings(make_capture):
    assert not run(make_capture, [
        connected(), att(OUT, "0a0500"), att(IN, "0b01"), att(IN, "1d0600aa"), att(OUT, "1e"),
        disconnected()], step=1_000_000)


def test_connection_findings(make_capture):
    found = run(make_capture, [connected(status=0x3E)]
                + [connected(), disconnected(reason=0x08)] * 3)
    assert {"Connection attempt failed", "Unexpected disconnection", "Very short connection",
            "Repeated reconnections"} <= set(found)


def test_pairing_and_encryption_failures(make_capture):
    found = run(make_capture, [
        connected(), l2cap(OUT, 6, bytes.fromhex("01030001100303")),
        l2cap(IN, 6, bytes.fromhex("0504")), event(0x08, bytes.fromhex("06400000"))])
    assert "Pairing failed: Confirm Value Failed" in found
    assert "Authentication or encryption failure" in found


def test_att_timeout_depends_on_observed_time(make_capture):
    items = [connected(), att(OUT, "0a0500"), att(IN, "1b0100aa")]
    short = run(make_capture, items)["No response to Read Request"]
    assert short.kind == HEURISTIC
    long = run(make_capture, items, step=40_000_000)["No response to Read Request"]
    assert (long.severity, long.kind) == (ERROR, PROTOCOL_ERROR)


def test_att_sequence_errors_and_repeats(make_capture):
    found = run(make_capture, [connected(), att(OUT, "0a0500"), att(OUT, "0a0600")]
                + [att(IN, "0b01")] + [att(OUT, "12050001"), att(IN, "010a050005")] * 6)
    assert "Request sent while another was outstanding" in found
    assert "Same operation repeated rapidly" in found
    assert any(t.startswith("ATT error: Insufficient Authentication") for t in found)


def test_command_failure_and_missing_response(make_capture):
    command = (2, b"\x01\x03\x0c\x00")
    failed = event(0x0F, bytes.fromhex("0c010604"))
    found = run(make_capture, [command, command, failed,
                               event(0x13, b"\x00")], step=2_000_000)
    assert any(t.startswith("HCI command without response") for t in found)
    found = run(make_capture, [(2, bytes.fromhex("0106040340 0013".replace(" ", ""))),
                               event(0x0F, bytes.fromhex("0c010604"))])
    assert "HCI command failed: Disconnect" in found


def test_malformed_unknown_and_drops(make_capture):
    content = build(records([acl(IN, struct.pack("<HH", 9, 4)), (1, b"\x04\x0e\x20\x00"),
                             (1, b"\x04\x99\x00"), att(IN, "09")]))
    content += struct.pack(">IIIIq", 4, 4, 2, 7, 10_000) + b"\x01\x03\x0c\x00"
    found = [i.title for i in detect(Capture(make_capture(content[:])))]
    assert any(t.startswith("Malformed data: Declared length") for t in found)
    assert any(t.startswith("Malformed data: ATT truncated") for t in found)
    assert any(t.startswith("Unknown Event 0x99") for t in found)
    assert "The capture reports dropped packets" in found


def test_sample_findings(sample):
    capture = Capture(sample)
    found = {i.title: i for i in detect(capture)}
    assert set(found) == {"Indication not confirmed", "Slow ATT responses (4)",
                          "Control message with no active stream: MIC_CLOSE (8)",
                          "Control message with no active stream: AUDIO_STOP (8)",
                          "MTU stayed at the minimum", "ATT error: Attribute Not Found (1)"}
    unconfirmed = found["Indication not confirmed"]
    assert (unconfirmed.packet, unconfirmed.severity, unconfirmed.kind) == (
        171, ERROR, PROTOCOL_ERROR)
    slow = found["Slow ATT responses (4)"]
    assert slow.kind == HEURISTIC and "consistent with" in slow.description
    assert [i.severity for i in found.values()].count(ERROR) == 1
