"""Frame and notification integrity of voice sessions, on synthetic traffic."""
import random

import pytest
from atvv_traffic import AUDIO, CONTROL, chunks, frames, notify, session, sine
from conftest import build
from traffic import att, records

from btsnoop_analyzer.analysis.issues import detect
from btsnoop_analyzer.core.capture import Capture
from btsnoop_analyzer.filters.engine import Context, compile_filter
from btsnoop_analyzer.profiles import atvv_frames

COUNT = 40
SINE = sine(256 * COUNT)
FIRST = 5  # packet of the first audio notification in session()
PIECE_US = 2286  # 7 pieces per 16 ms frame


def piece(frame, n):
    """Index in session() items of piece n (0-based) of frame number frame."""
    return FIRST + frame * 7 + n


def load(make_capture, items, step=PIECE_US, times=None):
    stamped = records(items, step)
    if times:
        stamped = [(flags, t, data) for t, (flags, _, data) in zip(times, stamped)]
    capture = Capture(make_capture(build(stamped)))
    voice, = capture.analysis.voice.voices.values()
    report = atvv_frames.assemble(capture, voice, voice.sessions[0])
    issues = [x for x in detect(capture) if x.category == "Voice"]
    return capture, report, issues


def titles(issues):
    return sorted(x.title.split(" (")[0] for x in issues)


def statuses(report):
    return [(f.seq, f.status) for f in report.frames if f.status != "ok"]


@pytest.mark.parametrize("variant", ["shift", "multiply"])
def test_clean_session(make_capture, variant):
    _, report, issues = load(make_capture, session(frames(SINE, variant=variant)))
    assert (len(report.headed()), report.variant, report.continuity) == (COUNT, variant, 1.0)
    assert not issues and not report.degraded


def test_lost_tail_is_one_truncated_frame(make_capture):
    items = session(frames(SINE))
    del items[piece(10, 6)]
    capture, report, issues = load(make_capture, items)
    assert statuses(report) == [(10, "truncated")]  # every later frame is still aligned
    assert (report.lost_bytes, report.lost_samples, report.lost_ms) == (14, 28, 1.75)
    assert report.continuity == 1.0 and titles(issues) == ["Truncated voice frames"]
    text = issues[0].description
    assert "120 of 134 bytes" in text and "not received by the host" in text
    assert "28 samples (1.75 ms at 16 kHz)" in text and "Packets between: none" in text
    mask = compile_filter("atvv.status == truncated")(Context(capture))
    assert mask.nonzero()[0].tolist() == list(range(piece(10, 0), piece(10, 6)))
    assert compile_filter("atvv.seq == 11 && atvv.piece == 1")(Context(capture)).sum() == 1
    assert "frame truncated: tail not received" in capture.info(piece(10, 1))
    assert "ATVV frame 0x000A, piece 2/7 (inferred)" in capture.info(piece(10, 1))
    decoded = capture.decode(piece(10, 0))
    header = decoded.fields[-1].children[-1]
    assert header.name == "ATVV Frame Header (inferred)" and header.children[0].value == "0x000A"
    data = capture.data(piece(10, 0))
    assert data[header.offset:header.offset + 2] == (10).to_bytes(2, "big")
    assert any("truncated" in e for e in decoded.errors)


def test_missing_frame_and_sync_inside_the_gap(make_capture):
    items = session(frames(SINE))
    items[piece(10, 0):piece(11, 0)] = [notify(CONTROL, b"\x0a\x00\x0a")]
    _, report, issues = load(make_capture, items)
    assert (report.missing_frames, len(report.sync_gaps), report.sync_mismatches) == (1, 1, [])
    assert titles(issues) == ["Missing voice frames"]


def test_lost_header_leaves_orphans(make_capture):
    items = session(frames(SINE))
    del items[piece(10, 0)]
    _, report, issues = load(make_capture, items)
    assert [f.status for f in report.frames if f.status != "ok"] == ["orphan"]
    assert report.frames[11].seq == 11 and report.frames[11].status == "ok"
    assert "Voice data without frame header" in titles(issues)


def test_extra_and_odd_pieces(make_capture):
    items = session(frames(SINE))
    items.insert(piece(11, 0), notify(AUDIO, bytes(14)))
    _, report, issues = load(make_capture, items)
    assert statuses(report) == [(10, "oversized")] and titles(issues) == ["Oversized voice frame"]
    items = session(frames(SINE))
    items[piece(10, 2)] = notify(AUDIO, bytes(17))
    _, report, issues = load(make_capture, items)
    assert [length for _, length, _ in report.odd_sizes] == [17]
    assert "Unexpected voice notification size" in titles(issues)


def renumbered(numbers):
    sent = frames(sine(256 * len(numbers)))
    return [n.to_bytes(2, "big") + f[2:] for n, f in zip(numbers, sent)]


def test_duplicate_and_wrap(make_capture):
    _, report, _ = load(make_capture, session(renumbered([0, 1, 1, 2])))
    assert len(report.sequence_errors) == 1 and "duplicate" in report.sequence_errors[0][1]
    _, report, _ = load(make_capture, session(renumbered([65534, 65535, 0, 1])))
    assert (report.missing_frames, report.sequence_errors) == (0, [])


def test_bad_header_and_corrupted_payload(make_capture):
    sent = frames(SINE)
    sent[10] = sent[10][:5] + b"\x5a" + sent[10][6:]
    _, report, issues = load(make_capture, session(sent))
    assert statuses(report) == [(10, "bad_header")]
    assert "Invalid voice frame header" in titles(issues)
    sent = frames(SINE)
    sent[10] = sent[10][:60] + bytes([sent[10][60] ^ 0x70]) + sent[10][61:]
    _, report, issues = load(make_capture, session(sent))
    assert [f.seq for f in report.inconsistent] == [10]
    assert titles(issues) == ["Voice payload inconsistent with next frame state"]


def test_sync_mismatch(make_capture):
    items = session(frames(SINE))
    items.insert(piece(16, 0), notify(CONTROL, b"\x0a\x00\x11"))  # next header is 0x0010
    capture, report, issues = load(make_capture, items)
    assert len(report.sync_mismatches) == 1
    assert titles(issues) == ["AUDIO_SYNC does not match frame sequence"]
    assert "AUDIO_SYNC, frame 0x0011" in capture.info(piece(16, 0))


def test_timing(make_capture):
    items = session(frames(SINE))
    times, now = [], 0
    for n in range(len(items)):  # four frames back to back, then a pause: on rate, bursty
        now += 100 if (n - FIRST) % 28 else 4 * 16000 - 27 * 100
        times.append(now)
    _, report, issues = load(make_capture, items, times=times)
    assert not report.episodes and not issues
    times = [n * PIECE_US + (300_000 if n >= piece(20, 0) else 0) for n in range(len(items))]
    _, report, issues = load(make_capture, items, times=times)
    assert [e.kind for e in report.episodes] == ["stall"]
    assert titles(issues) == ["Voice stream stall"]


def test_large_mtu_is_only_a_note(make_capture):
    items = session(frames(SINE))
    items[1:1] = [att(0, "027b00"), att(1, "037b00")]
    _, _, issues = load(make_capture, items)
    assert titles(issues) == ["Voice notifications smaller than the ATT MTU allows"]
    assert issues[0].severity == "Info" and "123" in issues[0].description


def test_control_oddities_and_missing_stop(make_capture):
    items = session(frames(SINE))[:-1] + [notify(CONTROL, b"\x04")]
    items += [notify(CONTROL, b"\x00"), notify(CONTROL, b"\x00")]
    _, _, issues = load(make_capture, items)
    assert titles(issues) == ["Control message with no active stream: AUDIO_STOP",
                              "Voice session without AUDIO_STOP"]


def test_random_streams_never_raise():
    rng = random.Random(7)
    for _ in range(1500):
        size, chunk = rng.randint(0, 200), rng.randint(0, 40)
        sent = [(n, n * rng.randint(0, 20000),
                 rng.randbytes(rng.choice([chunk, min(chunk, size), rng.randint(0, 60)])))
                for n in range(rng.randint(0, 30))]
        syncs = [(rng.randint(0, 30), rng.randint(0, 65535)) for _ in range(3)]
        report = atvv_frames.build(sent, size, chunk, rng.choice([None, 8000, 16000]), syncs)
        assert report.error or sorted(report.pieces) == [n for n, _, _ in sent]


def test_audio_that_looks_like_a_later_header_is_not_one(make_capture):
    sent = frames(SINE)
    fake = (30).to_bytes(2, "big") + sent[10][2:3] + bytes(3)  # seq ahead, same id, step 0
    sent[10] = sent[10][:40] + fake + sent[10][46:]
    _, report, _ = load(make_capture, session(sent))
    assert not report.missing_frames and not report.with_status("truncated")
    assert len(report.headed()) == COUNT


def test_resynchronises_after_surplus_data(make_capture):
    items = session(frames(SINE))
    items.insert(piece(10, 0), notify(AUDIO, b"\xff" * 20))
    del items[piece(20, 0) + 1:piece(30, 0) + 1]  # ten whole frames lost
    _, report, _ = load(make_capture, items)
    assert report.missing_frames == 10 and not report.with_status("orphan")
