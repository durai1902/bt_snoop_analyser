from conftest import build
from traffic import IN, OUT, att, connected, disconnected, event, l2cap, records

from btsnoop_analyzer.analysis.pairing import summary
from btsnoop_analyzer.core.capture import Capture


def load(make_capture, items):
    return Capture(make_capture(build(records(items))))


DISCOVERY = [
    connected(),
    att(OUT, "100100ffff0028"), att(IN, "1106" + "10001500" + "0f18"),
    att(OUT, "081000150003" + "28"), att(IN, "0907" + "1100" + "12" + "1200" + "192a"),
    att(OUT, "0413001300"), att(IN, "0501" + "1300" + "0229"),
    att(OUT, "1213000100"), att(IN, "13"),
    att(IN, "1b120050"),
]


def test_discovery_resolves_handles(make_capture):
    capture = load(make_capture, DISCOVERY)
    db = capture.analysis.gatt.databases[0, "peer"]
    assert [a.uuid for a in db.of_kind("service")] == ["0x180F"]
    characteristic, = db.of_kind("characteristic")
    assert (characteristic.uuid, characteristic.value_handle) == ("0x2A19", 0x12)
    assert [a.uuid for a in db.of_kind("descriptor")] == ["0x2902"]
    assert "[Battery Level]" in capture.info(9)
    assert all(t.response is not None for t in capture.analysis.gatt.transactions)


def test_each_side_has_its_own_handle_space(make_capture):
    capture = load(make_capture, [att(OUT, "1d0300aabb"), att(IN, "1e"), att(IN, "1b0300cc")])
    databases = capture.analysis.gatt.databases
    assert list(databases[0, "local"].operations) == [3]
    assert list(databases[0, "peer"].operations) == [3]
    assert capture.analysis.gatt.transactions[0].response == 1


def test_error_orphan_and_missing_response(make_capture):
    capture = load(make_capture, [
        att(OUT, "0a0500"), att(IN, "010a050002"), att(IN, "13"), att(OUT, "0a0600")])
    gatt = capture.analysis.gatt
    assert gatt.transactions[0].error == "Read Not Permitted"
    assert gatt.transactions[1].response is None
    assert gatt.orphans == [2]


def test_handle_reuse_creates_new_connection(make_capture):
    capture = load(make_capture, [
        connected(), att(OUT, "0a0500"), disconnected(), connected(), att(IN, "0b01"),
        connected(status=0x3E)])
    tracker = capture.analysis.tracker
    first, second = tracker.connections
    assert (first.end, second.start) == (2, 3)
    assert first.reason.startswith("Remote User Terminated")
    assert tracker.reconnections()["11:22:33:44:55:66"] == 1
    assert len(tracker.failed) == 1
    assert capture.analysis.gatt.orphans == [4]  # request did not survive the disconnect


def test_capture_starting_mid_connection_and_two_handles(make_capture):
    capture = load(make_capture, [att(IN, "1b0100aa", 0x40), att(IN, "1b0100bb", 0x41)])
    connections = capture.analysis.tracker.connections
    assert [c.handle for c in connections] == [0x40, 0x41]
    assert all(c.start is None for c in connections)


def test_pairing_events(make_capture):
    capture = load(make_capture, [
        connected(), l2cap(OUT, 6, bytes.fromhex("01030001100303")),
        l2cap(IN, 6, bytes.fromhex("0504"))])
    pairing = [e.text for e in capture.analysis.tracker.events if e.category == "Pairing"]
    assert pairing == ["Local: Pairing Request", "Peer: Pairing Failed (Confirm Value Failed)"]
    rows = dict(summary(capture.analysis, 0))
    assert rows["initiator IO Capability"].startswith("No Input No Output")
    assert rows["pairing failure"].startswith("packet 3: Confirm Value Failed")


def test_truncated_events_do_not_fail(make_capture):
    items = [event(code, b"") for code in (3, 5, 8, 14, 15, 62)]
    items += [event(62, bytes([sub])) for sub in (1, 2, 3, 10)]
    items += [att(IN, "11"), att(IN, "09"), att(IN, "05")]
    capture = load(make_capture, items)
    for i in range(len(capture)):
        capture.info(i)
        capture.decode(i)
