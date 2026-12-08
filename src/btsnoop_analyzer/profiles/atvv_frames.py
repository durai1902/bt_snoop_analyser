"""Rebuild the frames of one inferred ATVV v0.4 session and check their integrity.

A frame is a 6-byte header and ADPCM data, sent as notifications of
bytes_per_char (the last one shorter). Frames are never cut out of the
concatenated stream: one lost piece would shift every later frame. Each frame
starts at a piece that looks like a header instead.

Built on demand from the packets recorded by the indexing pass, and cached on
the capture. Never raises on bad input.
"""
from bisect import bisect_right
from dataclasses import dataclass, field

from ..decoders import att
from ..decoders.field import Field
from . import adpcm

SUPPORTED_VERSION = 0x0004
MAX_FRAME = 4096
MAX_SEQ_JUMP = 64  # how far ahead a header may be while a frame is still incomplete
MAX_MISSING = 2000  # a larger forward jump is reported as out of order, not as missing frames
PROBE_PAIRS = 200  # consecutive frame pairs used to choose the decoder variant
CONTINUITY_MIN = 0.95
STALL_MS = 100.0  # arrival behind the nominal frame rate
BACKLOG_MS = 100.0  # arrival ahead of it

OK, TRUNCATED, OVERSIZED, ORPHAN, BAD_HEADER = (
    "ok", "truncated", "oversized", "orphan", "bad_header")


@dataclass
class Frame:
    index: int
    seq: int | None = None  # None for orphan data
    remote_id: int | None = None
    predictor: int = 0
    step: int = 0
    packets: list = field(default_factory=list)
    sizes: list = field(default_factory=list)
    values: list = field(default_factory=list)  # dropped once the report is built
    received: int = 0
    missing: int = 0  # bytes
    first: int = 0  # elapsed microseconds
    last: int = 0
    status: str = OK
    gap: int = 0  # whole frames missing before this one
    inconsistent: bool = False
    stalled: bool = False
    problems: list = field(default_factory=list)

    @property
    def problem_text(self) -> str:
        return "; ".join(self.problems)


@dataclass
class Episode:
    kind: str  # "stall" or "backlog"
    packet: int
    peak: float  # ms


@dataclass
class FrameReport:
    frame_size: int = 0
    chunk_size: int = 0
    sample_rate: int | None = None
    error: str = ""  # why the frames cannot be rebuilt at all
    frames: list = field(default_factory=list)  # headed frames and orphan groups, in order
    pieces: dict = field(default_factory=dict)  # packet -> (frame, 1-based piece)
    odd_sizes: list = field(default_factory=list)  # (packet, size, why)
    sequence_errors: list = field(default_factory=list)  # (packet, text)
    sync_mismatches: list = field(default_factory=list)  # (packet, text)
    sync_matches: int = 0
    sync_gaps: list = field(default_factory=list)  # (packet, text): confirms missing frames
    episodes: list = field(default_factory=list)
    variant: str | None = None
    continuity: float | None = None  # share of consecutive pairs whose state matches
    unrecognised: bool = False
    drift_ms: float | None = None

    # -- totals ---------------------------------------------------------------
    def headed(self):
        return [f for f in self.frames if f.status != ORPHAN]

    def with_status(self, status):
        return [f for f in self.frames if f.status == status]

    @property
    def missing_frames(self):
        return sum(f.gap for f in self.frames)

    @property
    def inconsistent(self):
        return [f for f in self.frames if f.inconsistent]

    @property
    def pieces_per_frame(self):
        return -(-self.frame_size // self.chunk_size) if self.chunk_size else 0

    @property
    def samples_per_frame(self):
        return max(0, self.frame_size - adpcm.HEADER) * 2

    @property
    def lost_bytes(self):
        return (sum(f.missing for f in self.with_status(TRUNCATED))
                + (self.missing_frames + len(self.with_status(BAD_HEADER))) * self.frame_size)

    @property
    def lost_samples(self):
        return (sum(f.missing * 2 for f in self.with_status(TRUNCATED))
                + (self.missing_frames + len(self.with_status(BAD_HEADER)))
                * self.samples_per_frame)

    @property
    def lost_ms(self):
        return self.lost_samples * 1000 / self.sample_rate if self.sample_rate else None

    @property
    def degraded(self):
        return bool(self.unrecognised or self.missing_frames or self.inconsistent
                    or any(f.status != OK for f in self.frames))


def _next(seq):
    return (seq + 1) & 0xFFFF


def build(notifications, frame_size, chunk_size, sample_rate=None, syncs=()) -> FrameReport:
    """notifications: (packet, elapsed µs, value) in order; syncs: (packet, frame number)."""
    report = FrameReport(frame_size or 0, chunk_size or 0, sample_rate)
    if not frame_size or not adpcm.HEADER < frame_size <= MAX_FRAME:
        report.error = f"declared frame size {frame_size}"
    elif not chunk_size or chunk_size < adpcm.HEADER:
        report.error = f"declared bytes per characteristic {chunk_size}"
    if report.error:
        return report
    _assemble(report, notifications)
    _classify(report)
    _sequence(report)
    _sync(report, syncs)
    _continuity(report)
    _timing(report)
    for frame in report.frames:
        frame.values = []
    return report


def _assemble(report, notifications):
    size = report.frame_size
    full = min(report.chunk_size, size)
    remote_id = current = headed = None
    excess = None  # pieces that do not fit the current frame
    previous = None  # length of the previous notification

    tail = size - (report.pieces_per_frame - 1) * report.chunk_size
    notifications = list(notifications)

    def ends_in_tail(n):
        """Would a frame starting at notification n finish with its short last piece?"""
        if tail >= full:
            return True  # no short piece to go by
        last = n + report.pieces_per_frame - 1
        return (last < len(notifications) and len(notifications[last][2]) == tail
                and all(len(v) == full for _, _, v in notifications[n:last]))

    def new(**values):
        frame = Frame(len(report.frames), **values)
        report.frames.append(frame)
        return frame

    def add(frame, packet, when, value):
        if not frame.packets:
            frame.first = when
        frame.packets.append(packet)
        frame.sizes.append(len(value))
        frame.values.append(value)
        frame.received += len(value)
        frame.last = when

    def close():
        """Decide what the pieces that did not fit were."""
        nonlocal excess
        if not excess:
            excess = None
            return
        # about a frame's worth of data is a frame whose header never arrived;
        # less is extra data inside the frame before it
        if len(excess) >= max(2, report.pieces_per_frame - 1):
            frame = new(status=ORPHAN)
        else:
            frame = headed
        for piece in excess:
            add(frame, *piece)
        excess = None

    for n, (packet, when, value) in enumerate(notifications):
        header = False
        bad = False
        if len(value) == full and len(value) >= adpcm.HEADER:
            seq, rid, step = int.from_bytes(value[:2], "big"), value[2], value[5]
            if headed is None:
                # nothing to compare with: take the session's first piece, or one that
                # follows the short tail of a frame whose header was lost
                header = step <= 88 and (previous is None or previous < full or full == size)
            elif rid == remote_id:
                # While a frame is incomplete, audio bytes must not be taken for a header. The
                # expected sequence number (1 value in 65536) is enough. A header further
                # ahead is not: quiet audio is full of zero bytes, which pass for a small
                # sequence number, remote id 0 and a low step index. It must also be
                # followed by a tail exactly where its own frame would end.
                expected = _next(headed.seq)
                ahead = (seq - expected) & 0xFFFF
                if step <= 88:
                    # after a complete frame any header is accepted; among surplus data,
                    # only one that starts right after a short piece
                    boundary = excess is None or previous < full or tail >= full
                    header = ((headed.received >= size and boundary) or ahead == 0
                              or (ahead <= MAX_SEQ_JUMP and ends_in_tail(n)))
                else:
                    bad = ahead == 0
        previous = len(value)
        if header or bad:
            close()
            remote_id = value[2] if remote_id is None else remote_id
            headed = current = new(
                seq=int.from_bytes(value[:2], "big"), remote_id=value[2],
                predictor=int.from_bytes(value[3:5], "big", signed=True), step=value[5],
                status=BAD_HEADER if bad else OK)
            add(headed, packet, when, value)
        elif headed is None:
            if current is None:
                current = new(status=ORPHAN)
            add(current, packet, when, value)
        elif excess is not None or headed.received + len(value) > size:
            excess = excess or []
            excess.append((packet, when, value))
        else:
            add(headed, packet, when, value)
    close()


def _classify(report):
    size, chunk = report.frame_size, report.chunk_size
    full = min(chunk, size)
    tail = size - (report.pieces_per_frame - 1) * chunk
    for frame in report.frames:
        for n, (packet, length) in enumerate(zip(frame.packets, frame.sizes), 1):
            report.pieces[packet] = (frame, n)
            if length not in (full, tail):
                report.odd_sizes.append((packet, length, "unexpected size"))
            elif length < full and n < len(frame.packets) and sum(frame.sizes[:n]) != size:
                report.odd_sizes.append((packet, length, "short piece that is not last"))
        if frame.status == ORPHAN:
            frame.problems.append("data without a frame header")
        elif frame.status == BAD_HEADER:
            frame.problems.append(f"invalid header: step index {frame.step}")
        elif frame.received < size:
            frame.status, frame.missing = TRUNCATED, size - frame.received
            tail_lost = (frame.missing == tail
                         and len(frame.packets) == report.pieces_per_frame - 1)
            frame.problems.append("frame truncated: tail not received" if tail_lost else
                                  f"frame truncated: {frame.missing} bytes not received")
        elif frame.received > size:
            frame.status = OVERSIZED
            frame.problems.append(f"frame oversized: {frame.received} of {size} bytes")


def _sequence(report):
    previous = None
    for frame in report.headed():
        if previous is not None:
            delta = (frame.seq - previous.seq) & 0xFFFF
            if delta == 0:
                text = f"duplicate sequence 0x{frame.seq:04X}"
            elif delta - 1 > MAX_MISSING:
                text = f"sequence went from 0x{previous.seq:04X} to 0x{frame.seq:04X}"
            else:
                frame.gap, text = delta - 1, ""
                if frame.gap:
                    frame.problems.append(f"{frame.gap} frame(s) missing before this one")
            if text:
                frame.problems.append(text)
                report.sequence_errors.append((frame.packets[0], text))
        previous = frame


def _sync(report, syncs):
    headed = report.headed()
    starts = [f.packets[0] for f in headed]
    for packet, value in syncs:
        n = bisect_right(starts, packet)
        if n == len(headed):
            continue  # nothing followed
        frame = headed[n]
        if value == frame.seq:
            report.sync_matches += 1
        elif frame.gap and 0 < (frame.seq - value) & 0xFFFF <= frame.gap:
            report.sync_gaps.append((packet, f"AUDIO_SYNC 0x{value:04X} lies in the gap before "
                                             f"frame 0x{frame.seq:04X}"))
        else:
            report.sync_mismatches.append(
                (packet, f"AUDIO_SYNC 0x{value:04X}, next frame header 0x{frame.seq:04X}"))


def _continuity(report):
    headed = report.headed()
    pairs = [(a, b) for a, b in zip(headed, headed[1:])
             if a.status == OK and b.status != BAD_HEADER and b.seq == _next(a.seq)]
    if not pairs:
        return

    def matches(a, b, variant):
        payload = b"".join(a.values)[adpcm.HEADER:report.frame_size]
        return adpcm.decode_frame(payload, a.predictor, a.step, variant)[1:] == (
            b.predictor, b.step)

    probe = pairs[:PROBE_PAIRS]
    scores = {v: sum(matches(a, b, v) for a, b in probe) for v in adpcm.VARIANTS}
    best = max(adpcm.VARIANTS, key=scores.get)  # a tie keeps the first, "shift"
    if scores[best] < CONTINUITY_MIN * len(probe):
        report.unrecognised = True
        report.continuity = scores[best] / len(probe)
        return
    report.variant = best
    good = 0
    for a, b in pairs:
        if matches(a, b, best):
            good += 1
        else:
            a.inconsistent = True
            a.problems.append("payload inconsistent with the next frame state")
    report.continuity = good / len(pairs)


def _timing(report):
    headed = report.headed()
    if not headed or not report.sample_rate:
        return
    period = report.samples_per_frame * 1000 / report.sample_rate  # ms
    start, position, episode, lag = headed[0].first, 0, None, 0.0
    for n, frame in enumerate(headed):
        if n:
            position += 1 + frame.gap
        lag = (frame.first - start) / 1000 - position * period
        kind = "stall" if lag > STALL_MS else "backlog" if lag < -BACKLOG_MS else None
        if kind is None:
            episode = None
        elif episode is None or episode.kind != kind:
            episode = Episode(kind, frame.packets[0], abs(lag))
            report.episodes.append(episode)
            if kind == "stall":
                frame.stalled = True
        else:
            episode.peak = max(episode.peak, abs(lag))
    report.drift_ms = lag


# -- capture access -------------------------------------------------------------
def assemble(capture, voice, session) -> FrameReport:
    """The report of one session, built on first use."""
    report = capture.voice_reports.get(session.start)
    if report is None:
        if voice.version != SUPPORTED_VERSION:
            report = FrameReport(error=f"ATVV version {voice.version_text}")
        else:
            elapsed = capture.timeline.elapsed
            report = build(
                ((i, elapsed[i], att.value_of(capture.analysis.payload(i)))
                 for i in session.packets),
                session.frame_size, session.chunk_size, session.sample_rate, session.syncs)
        capture.voice_reports[session.start] = report
    return report


def reports(capture):
    """Yield (connection number, session index, voice, session, report)."""
    for number, voice in sorted(capture.analysis.voice.voices.items()):
        for n, session in enumerate(voice.sessions):
            yield number, n, voice, session, assemble(capture, voice, session)


def lookup(capture, i):
    """(report, frame, 1-based piece) when packet i is part of a voice frame, else None."""
    analysis = capture.analysis
    voice = analysis.voice.voices.get(analysis.connection[i])
    if voice is None or analysis.attribute[i] != voice.audio or analysis.opcode[i] != 0x1B:
        return None
    n = bisect_right(voice.sessions, i, key=lambda s: s.start) - 1
    if n < 0:
        return None
    report = assemble(capture, voice, voice.sessions[n])
    found = report.pieces.get(i)
    return (report, *found) if found else None


def describe(report, frame, piece) -> str:
    if frame.status == ORPHAN:
        text = f"ATVV data without frame header, piece {piece} (inferred)"
    else:
        text = f"ATVV frame 0x{frame.seq:04X}, piece {piece}/{report.pieces_per_frame} (inferred)"
        if frame.problems:
            text += f", {frame.problem_text}"
    return text


def header_field(data, offset, reassembled) -> Field | None:
    header = data[offset:offset + adpcm.HEADER]
    if len(header) < adpcm.HEADER:
        return None
    parts = (("Seq", f"0x{int.from_bytes(header[:2], 'big'):04X}", 0, 2),
             ("Remote ID", str(header[2]), 2, 1),
             ("Predictor", str(int.from_bytes(header[3:5], "big", signed=True)), 3, 2),
             ("Step Index", str(header[5]), 5, 1))
    return Field("ATVV Frame Header (inferred)", "", offset, adpcm.HEADER, children=[
        Field(name, value, offset + at, length, reassembled=reassembled)
        for name, value, at, length in parts], reassembled=reassembled)
