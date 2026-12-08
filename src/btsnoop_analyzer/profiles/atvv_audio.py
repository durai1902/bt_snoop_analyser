"""Decode the audio of one inferred ATVV session. Never raises on bad input.

Frames come from atvv_frames. Truncated frames are decoded as far as they were
received and padded with silence, missing frames become silence, and data without
a frame header is never decoded. Only v0.4 is decoded; v1.0 uses a framing that
has not been verified against real traffic, and a session whose decoder variant
cannot be matched to its frame headers is reported as not decodable.
"""
import os
import wave
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

from ..decoders import att
from . import adpcm, atvv_frames
from .atvv import DEFAULT_RATE

SUPPORTED_VERSION = atvv_frames.SUPPORTED_VERSION
MAX_GAP_SECONDS = 30  # a longer gap is not filled with silence


@dataclass
class DecodedAudio:
    samples: np.ndarray = field(default_factory=lambda: np.zeros(0, np.int16))
    sample_rate: int = DEFAULT_RATE
    frames: int = 0  # complete frames received
    missing_frames: int = 0  # replaced by silence
    bad_frames: int = 0  # truncated or with an invalid header
    filled: list = field(default_factory=list)  # (first, end) samples filled with silence
    warnings: list = field(default_factory=list)
    error: str = ""  # why the session cannot be decoded at all

    @property
    def decodable(self) -> bool:
        return not self.error

    @property
    def seconds(self) -> float:
        return len(self.samples) / self.sample_rate


@dataclass
class Plan:
    """What to decode, copied out of the capture so a worker never touches the mmap."""
    sample_rate: int
    variant: str
    samples_per_frame: int
    steps: list = field(default_factory=list)  # (missing before, payload or None, state)
    counts: tuple = (0, 0, 0)  # complete, missing, bad
    warnings: list = field(default_factory=list)


def problem(voice, session) -> str:
    """Why this session cannot be decoded, or "". Cheap: does not look at the frames."""
    if voice.version != SUPPORTED_VERSION:
        return f"not decodable (ATVV version {voice.version_text})"
    if session.sample_rate is None:
        return f"not decodable (unknown codec 0x{session.codec:04X})"
    size = session.frame_size
    if not size or not adpcm.HEADER < size <= atvv_frames.MAX_FRAME:
        return f"not decodable (declared frame size {size})"
    if not session.packets:
        return "no audio notifications"
    return ""


def collect(capture, voice, session) -> Plan:
    report = atvv_frames.assemble(capture, voice, session)
    plan = Plan(session.sample_rate, report.variant or "shift", report.samples_per_frame)
    most = MAX_GAP_SECONDS * session.sample_rate // max(1, report.samples_per_frame)
    for frame in report.headed():
        payload = None
        if frame.status != atvv_frames.BAD_HEADER:
            data = b"".join(att.value_of(capture.analysis.payload(i)) for i in frame.packets)
            payload = data[adpcm.HEADER:report.frame_size]
        gap = frame.gap
        if gap > most:
            gap = 0
            plan.warnings.append(f"a gap before frame 0x{frame.seq:04X} was not filled")
        plan.steps.append((gap, payload, frame.predictor, frame.step))
    truncated = len(report.with_status(atvv_frames.TRUNCATED))
    bad = truncated + len(report.with_status(atvv_frames.BAD_HEADER))
    plan.counts = (len(report.headed()) - bad, report.missing_frames, bad)
    if report.unrecognised:
        plan.warnings.append("unrecognised")
    elif report.variant is None and plan.steps:
        plan.warnings.append("decoder variant not verified (too few consecutive frames)")
    if bad:
        plan.warnings.append(f"{bad} damaged frame(s), missing samples are silent")
    if report.missing_frames:
        plan.warnings.append(f"{report.missing_frames} missing frame(s) replaced by silence")
    if orphans := report.with_status(atvv_frames.ORPHAN):
        plan.warnings.append(f"{len(orphans)} block(s) of data without a header were skipped")
    return plan


def render(plan: Plan) -> DecodedAudio:
    result = DecodedAudio(sample_rate=plan.sample_rate)
    if "unrecognised" in plan.warnings:
        result.error = "not decodable (ADPCM variant not recognised)"
        return result
    result.frames, result.missing_frames, result.bad_frames = plan.counts
    result.warnings = list(plan.warnings)
    pieces, position = [], 0

    def silence(count):
        nonlocal position
        if count > 0:
            if result.filled and result.filled[-1][1] == position:
                result.filled[-1] = (result.filled[-1][0], position + count)
            else:
                result.filled.append((position, position + count))
            pieces.append(np.zeros(count, np.int16))
            position += count

    for gap, payload, predictor, step in plan.steps:
        silence(gap * plan.samples_per_frame)
        decoded = 0
        if payload is not None:
            samples = adpcm.decode_frame(payload, predictor, step, plan.variant)[0]
            pieces.append(samples)
            decoded = len(samples)
            position += decoded
        silence(plan.samples_per_frame - decoded)
    if pieces:
        result.samples = np.concatenate(pieces)
    return result


def decode_session(capture, voice, session) -> DecodedAudio:
    if error := problem(voice, session):
        return DecodedAudio(sample_rate=session.sample_rate or DEFAULT_RATE, error=error)
    return annotate(render(collect(capture, voice, session)), session)


def annotate(result, session) -> DecodedAudio:
    if session.codec is None:
        result.warnings.insert(0, "no MIC_OPEN seen: 8 kHz assumed")
    return result


def file_name(capture, voice_number, session_number, session) -> str:
    handle = capture.analysis.tracker.connections[voice_number].handle
    return (f"{capture.reader.path.stem}_voice_0x{handle:04X}_{session_number + 1:02d}"
            f"_packet{session.start + 1}.wav")


def write_wav(path, audio: DecodedAudio, protect=None):
    """16-bit mono PCM. `protect` names a file (the capture) that must not be overwritten."""
    path = Path(path)
    if protect is not None and path.exists() and path.samefile(protect):
        raise ValueError("Refusing to overwrite the capture being analysed")
    if not audio.decodable or not len(audio.samples):
        raise ValueError(audio.error or "there is no audio to save")
    partial = path.with_name(path.name + ".part")
    try:
        with wave.open(str(partial), "wb") as out:
            out.setnchannels(1)
            out.setsampwidth(2)
            out.setframerate(audio.sample_rate)
            out.writeframes(audio.samples.astype("<i2").tobytes())
        os.replace(partial, path)
    finally:
        partial.unlink(missing_ok=True)
