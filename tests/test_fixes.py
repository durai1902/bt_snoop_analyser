"""Cancelled connections, carried-over names, numbered connections and bad timestamps."""
import struct

import pytest

from atvv_traffic import frames, session, sine
from conftest import EPOCH, build
from traffic import IN, OUT, att, connected, disconnected, event, l2cap, records

from btsnoop_analyzer.analysis.issues import detect
from btsnoop_analyzer.analysis.statistics import Statistics
from btsnoop_analyzer.core.capture import Capture
from btsnoop_analyzer.filters.engine import Context, compile_filter

CANCEL = (2, b"\x01\x0e\x20\x00")
ENCRYPTED = event(0x08, bytes.fromhex("00400001"))
DISCOVERY = [att(OUT, "081000150003" + "28"), att(IN, "0907" + "1100" + "12" + "1200" + "192a")]


def load(make_capture, items):
    return Capture(make_capture(build(records(items))))


def titles(capture):
    return [i.title for i in detect(capture)]


def test_host_cancel_is_not_a_failure(make_capture):
    capture = load(make_capture, [CANCEL, event(0x0E, b"\x01\x0e\x20\x00"), connected(status=0x02)])
    assert not capture.analysis.tracker.failed and not titles(capture)
    # without a cancel, or with a refused one, the same status is still a failure
    assert titles(load(make_capture, [connected(status=0x02)])) == ["Connection attempt failed"]
    refused = [CANCEL, event(0x0E, b"\x01\x0e\x20\x0c"), connected(status=0x02)]
    assert "Connection attempt failed" in titles(load(make_capture, refused))


def reconnect(first_extra=(), second_extra=()):
    return [connected(), ENCRYPTED, *DISCOVERY, *first_extra, disconnected(), connected(),
            *second_extra, att(IN, "1b120050")]


def test_names_carry_over_to_a_bonded_reconnection(make_capture):
    capture = load(make_capture, reconnect())
    last = len(capture) - 1
    assert capture.analysis.attribute_label(last) == "Battery Level (carried over)"
    assert capture.analysis.gatt.databases[1, "peer"].inherited_from == 0


def test_names_do_not_carry_over_when_unsafe(make_capture):
    pairing = [l2cap(OUT, 6, bytes.fromhex("01030001100303"))]
    service_changed = [att(IN, "08100020000328"), att(IN, "1d0300" + "0100ffff")]
    changed_discovery = [att(OUT, "080100ffff0328"), att(IN, "0907" + "0200" + "20" + "0300052a")]
    for items in (reconnect(second_extra=pairing),
                  reconnect(first_extra=changed_discovery, second_extra=service_changed[1:]),
                  [connected(), *DISCOVERY, disconnected(), connected(), att(IN, "1b120050")]):
        capture = load(make_capture, items)
        assert capture.analysis.attribute_label(len(capture) - 1) == ""


def test_connections_are_numbered_only_when_needed(make_capture):
    one = load(make_capture, [connected()]).analysis.tracker
    assert one.label(0) == "0x0040"
    capture = load(make_capture, [connected(), att(IN, "1b010000"), disconnected(), connected(),
                                  att(IN, "1b010000")])
    tracker = capture.analysis.tracker
    assert [tracker.label(n) for n in (0, 1)] == ["0x0040 #1", "0x0040 #2"]
    # same handle and attribute on both: the grid groups must stay distinct
    labels = [g.label for g in Statistics(capture).gatt_handles()]
    assert len(set(labels)) == 2


def test_voice_basis_follows_discovery(make_capture):
    items = session(frames(sine(512)))
    assert load(make_capture, items).analysis.voice_basis(0) == "inferred"
    suffix = bytes.fromhex("64b617f601af7dbc054f215a")  # AB5E000x-5A21-4F05-...
    discovery = []
    for handle, n in ((0x33, 2), (0x35, 3), (0x38, 4)):
        entry = struct.pack("<HBH", handle - 1, 0x10, handle) + suffix + struct.pack("<I", 0xAB5E0000 | n)
        discovery += [att(OUT, "080100ffff0328"), att(IN, "0915" + entry.hex())]
    capture = load(make_capture, items[:1] + discovery + items[1:])
    assert capture.analysis.voice_confirmed(0)
    # frame boundaries stay "inferred"; only the service itself is confirmed by discovery
    assert not any("(inferred)" in capture.info(i) for i in range(len(capture))
                   if "ATVV frame" not in capture.info(i))


def test_bad_timestamps_and_clock_steps(make_capture):
    command = b"\x01\x03\x0c\x00"
    day = 86_400 * 1_000_000
    stamps = [EPOCH + 1_000_000, EPOCH + 2_000_000,
              EPOCH + 14 * day, EPOCH + 14 * day + 3_000_000]  # clock set after boot
    content = build([(2, ts, command) for ts in stamps])
    content += struct.pack(">IIIIq", 4, 4, 2, 0, 0) + command  # zeroed record
    content += struct.pack(">IIIIq", 4, 4, 2, 0, -2**60) + command
    capture = Capture(make_capture(content))
    assert [capture.relative(i) for i in range(6)] == [0, 1, 1, 4, 4, 4]
    assert capture.duration == 4 and capture.valid_range() == (0, 3)
    assert len(Statistics(capture).rates(1.0).time) == 5
    context = Context(capture)
    assert compile_filter("frame.time_relative >= 1")(context).sum() == 5
    assert compile_filter('frame.time >= "00:00:00"')(context).sum() == 4
    assert {"Records with invalid timestamps (2)", "Capture clock changed (1)"} <= set(titles(capture))


def credit_channel(result=0, destination=0x41):
    request = struct.pack("<BBHHHHHH", 0x14, 1, 10, 0x25, 0x40, 100, 100, 5)
    response = struct.pack("<BBHHHHHH", 0x15, 1, 10, destination, 100, 100, 5, result)
    return [connected(), l2cap(OUT, 5, request), l2cap(IN, 5, response),
            l2cap(OUT, 0x41, b"abc"), l2cap(IN, 0x40, b"xyz")]


def test_le_credit_based_channel_names_both_directions(make_capture):
    capture = load(make_capture, credit_channel())
    assert [capture.protocol(i) for i in (3, 4)] == ["OTS", "OTS"]
    assert not any(key[1] == "request" for key in capture.analysis.channels if len(key) == 3)
    refused = load(make_capture, credit_channel(result=2, destination=0))
    assert refused.protocol(3) == "L2CAP" and refused.protocol(4) == "OTS"  # source CID is ours
    zero = load(make_capture, credit_channel(result=0, destination=0))
    assert zero.protocol(3) == "L2CAP"


def test_enhanced_credit_based_channels(make_capture):
    request = struct.pack("<BBHHHHHHH", 0x17, 2, 12, 0x27, 100, 100, 5, 0x40, 0x42)
    response = struct.pack("<BBHHHHHHH", 0x18, 2, 12, 100, 100, 5, 0, 0x51, 0x52)
    capture = load(make_capture, [connected(), l2cap(OUT, 5, request), l2cap(IN, 5, response),
                                  l2cap(OUT, 0x51, b"a"), l2cap(OUT, 0x52, b"b"),
                                  l2cap(IN, 0x42, b"c")])
    assert [capture.protocol(i) for i in (3, 4, 5)] == ["EATT"] * 3


def test_empty_capture_counts_as_open(make_capture, tmp_path, monkeypatch):
    import os
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication
    from btsnoop_analyzer.gui import export_dialog
    from btsnoop_analyzer.gui.main_window import MainWindow
    app = QApplication.instance() or QApplication([])
    window = MainWindow()
    calls = []
    monkeypatch.setattr(export_dialog, "run", lambda *args: calls.append(args) or "")

    def open_and_wait(path):
        window.open_file(str(path))
        for _ in range(1000):
            app.processEvents()
            if (window.capture is not None and window._thread is None
                    and window.capture.reader.path == path):
                return
            QApplication.instance().thread().msleep(10)
        raise AssertionError("capture did not load")

    empty = make_capture(build([]))
    open_and_wait(empty)
    first = window.capture
    assert first is not None and len(first) == 0
    window._export()  # an empty capture is still open
    assert len(calls) == 1
    window.show_issues()
    assert window.tree.tree.currentItem() is window.tree.issue_root
    other = tmp_path / "other.bin"
    other.write_bytes(build(records([connected()])))
    open_and_wait(other)
    assert window.capture is not first and len(window.capture) == 1
    assert first.reader._file.closed  # the empty capture was released
