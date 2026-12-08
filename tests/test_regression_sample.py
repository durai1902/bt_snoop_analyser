"""Compare the application with a deliberately separate minimal parse of the same file."""
import struct
from collections import Counter

import pytest

from btsnoop_analyzer.analysis import session
from btsnoop_analyzer.core.capture import Capture
from btsnoop_analyzer.analysis.issues import PROTOCOL_ERROR, detect
from btsnoop_analyzer.filters.engine import Context, compile_filter
from btsnoop_analyzer.profiles import atvv_audio, atvv_frames


def independent(path):
    blob, offset, records = path.read_bytes(), 16, []
    while offset < len(blob):
        _, length, flags, _, ts = struct.unpack_from(">IIIIq", blob, offset)
        records.append((offset, flags, ts, blob[offset + 24:offset + 24 + length]))
        offset += 24 + length
    return records


def address(raw):
    return ":".join(f"{b:02X}" for b in reversed(raw))


def test_matches_independent_parse(sample):
    expected = independent(sample)
    capture = Capture(sample)
    assert not capture.reader.errors
    assert len(capture) == len(expected)
    assert list(capture.reader.offsets) == [r[0] for r in expected]
    assert list(capture.reader.timestamps) == [r[2] for r in expected]
    assert all(capture.data(i) == r[3] for i, r in enumerate(expected))
    assert capture.type_counts == Counter(r[3][0] for r in expected)


def test_reference_values(sample):
    capture = Capture(sample)
    assert len(capture) == 17463
    assert capture.type_counts == {1: 122, 2: 17171, 4: 170}
    assert list(capture.by_handle) == [0x200]
    assert round(capture.duration, 2) == 201.05


def test_every_packet_decodes_cleanly(sample):
    capture = Capture(sample)
    for i in range(len(capture)):
        assert not capture.decode(i).errors, i + 1
        assert "Unknown" not in capture.info(i), i + 1


def test_direction_agrees_with_packet_type(sample):
    capture = Capture(sample)
    assert not any(capture.received(i) for i in capture.by_type[1])
    assert all(capture.received(i) for i in capture.by_type[4])


def test_connection_and_devices(sample):
    tracker = Capture(sample).analysis.tracker
    connection, = tracker.connections
    raw = [r[3] for r in independent(sample)]
    # expected identities are read from the capture, so none are written down here
    complete = next(p for p in raw if p[:2] == b"\x04\x3e" and p[3] in (0x01, 0x0A))
    bd_addr = next(p for p in raw if p[:2] == b"\x04\x0e" and p[4:6] == b"\x09\x10")
    local_name = next(p for p in reversed(raw) if p[:3] == b"\x01\x13\x0c")
    assert (connection.handle, connection.peer) == (0x200, address(complete[9:15]))
    assert (connection.start, connection.end, connection.encrypted) == (102, None, True)
    assert connection.mtu == 23
    assert len(connection.parameters) == 2
    assert tracker.local.address == address(bd_addr[7:13])
    assert tracker.local.name == local_name[4:].split(b"\0")[0].decode()
    assert not tracker.failed


def test_l2cap_and_att(sample):
    analysis = Capture(sample).analysis
    assert {k: len(v) for k, v in analysis.pdus.items()} == {session.ATT: 17169,
                                                            session.SIGNALING: 2}
    assert not analysis.fragments and not analysis.errors
    assert {o: len(v) for (k, o), v in analysis.by_opcode.items() if k == session.ATT} == {
        0x01: 1, 0x02: 3, 0x03: 3, 0x08: 1, 0x0A: 2, 0x0B: 2, 0x12: 37, 0x13: 37, 0x1B: 17082,
        0x1D: 1}


def test_gatt(sample):
    capture = Capture(sample)
    gatt = capture.analysis.gatt
    peer = gatt.databases[0, "peer"]
    assert len(peer.operations[0x35]) == 16961
    assert list(gatt.databases[0, "local"].operations) == [3]
    assert 1 in peer.operations
    assert not gatt.orphans
    unanswered = [t.request for t in gatt.transactions if t.response is None]
    assert unanswered == [171]  # the unconfirmed indication
    assert not peer.of_kind("service")


def test_voice_detection(sample):
    voice, = Capture(sample).analysis.voice.voices.values()
    assert (voice.tx, voice.control, voice.audio, voice.frame_size) == (0x33, 0x38, 0x35, 134)
    assert sum(s.notifications for s in voice.sessions) == 16961
    assert all(s.stop is not None for s in voice.sessions)


def test_voice_sessions_decode(sample):
    capture = Capture(sample)
    voice, = capture.analysis.voice.voices.values()
    assert len(voice.sessions) == 8
    for session_ in voice.sessions:
        audio = atvv_audio.decode_session(capture, voice, session_)
        assert audio.decodable and audio.sample_rate == 16000
        assert audio.frames == session_.bytes / 134
        assert (audio.missing_frames, audio.bad_frames, audio.warnings) == (0, 0, [])
        assert abs(audio.seconds - session_.duration) / session_.duration < 0.05


def test_voice_frame_integrity(sample):
    capture = Capture(sample)
    found = [report for *_, report in atvv_frames.reports(capture)]
    assert len(found) == 8
    for report in found:
        assert report.variant == "shift" and report.continuity >= 0.99
        assert not report.degraded and not report.odd_sizes and not report.episodes
    assert not [x for x in detect(capture)
                if x.category == "Voice" and x.kind == PROTOCOL_ERROR]


@pytest.fixture
def anycon(sample):
    path = sample.with_name("btsnoop_hci_anycon.bin")
    if not path.exists():
        pytest.skip("btsnoop_hci_anycon.bin is not available")
    return path


def test_truncated_frames_capture(anycon):
    capture = Capture(anycon)
    found = list(atvv_frames.reports(capture))
    reports = [report for *_, report in found]
    assert [len(r.headed()) for r in reports] == [1290, 1294, 1162]
    assert [len(r.with_status("truncated")) for r in reports] == [19, 13, 11]
    for r in reports:
        tail = r.frame_size - 6 * r.chunk_size
        assert {f.missing for f in r.with_status("truncated")} == {tail}
        assert not (r.missing_frames or r.with_status("orphan") or r.odd_sizes)
        assert (r.variant, r.continuity) == ("multiply", 1.0)
    first = reports[0].with_status("truncated")[0]
    assert (first.seq, first.packets[0] + 1, first.packets[-1] + 1) == (0x39, 1135, 1140)
    assert reports[0].frames[first.index + 1].packets[0] + 1 == 1141
    assert sum(r.sync_matches for r in reports) == 238
    assert not any(r.sync_mismatches for r in reports)
    titles = [x.title for x in detect(capture) if x.category == "Voice"]
    assert not any("stall" in t for t in titles)
    assert any("smaller than the ATT MTU" in t for t in titles)
    assert compile_filter("atvv.status == truncated")(Context(capture)).sum() == 43 * 6
