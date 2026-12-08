"""Reassemble and decode the audio of one inferred ATVV session. Never raises on bad input.

Only v0.4 (ADPCM, 6-byte frame header) is decoded. v1.0 uses a different framing
that has not been verified against real traffic, so it is reported as not
decodable rather than guessed at.
"""
import os
import wave
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

from ..decoders import att
from . import adpcm
from .atvv import DEFAULT_RATE

SUPPORTED_VERSION = 0x0004
MAX_FRAME = 4096
MAX_GAP_SECONDS = 30  # a longer jump in sequence numbers is not filled with silence


@dataclass
class DecodedAudio:
    samples: np.ndarray = field(default_factory=lambda: np.zeros(0, np.int16))
    sample_rate: int = DEFAULT_RATE
    frames: int = 0  # complete frames received
    missing_frames: int = 0  # replaced by silence
    bad_frames: int = 0  # broken by lost pieces or an invalid header
    warnings: list = field(default_factory=list)
    error: str = ""  # why the session cannot be decoded at all

    @property
    def decodable(self) -> bool:
        return not self.error

    @property
    def seconds(self) -> float:
        return len(self.samples) / self.sample_rate


def problem(voice, session) -> str:
    """Why this session cannot be decoded, or ""."""
    if voice.version != SUPPORTED_VERSION:
        return f"not decodable (ATVV version {voice.version_text})"
    if session.sample_rate is None:
        return f"not decodable (unknown codec 0x{session.codec:04X})"
    if not voice.frame_size or not adpcm.HEADER < voice.frame_size <= MAX_FRAME:
        return f"not decodable (declared frame size {voice.frame_size})"
    if not session.packets:
        return "no audio notifications"
    return ""


def collect(capture, session) -> list[bytes]:
    """The notification values of a session, copied out of the capture."""
    return [att.value_of(capture.analysis.payload(i)) for i in session.packets]


def assemble(chunks, frame_size, chunk_size) -> tuple[list, int, int]:
    """Cut notification values into frames: (frames, broken frames, leftover bytes).

    When a frame ends in a shorter piece (134 = 6 x 20 + 14), that piece marks the
    boundary, so one lost notification costs one frame instead of shifting all the
    later cuts. Otherwise the values are simply concatenated and cut.
    """
    tail = frame_size % chunk_size if chunk_size else 0
    marked = bool(tail) and chunk_size < frame_size and all(len(c) <= chunk_size for c in chunks)
    frames, broken, buffer = [], 0, bytearray()
    if not marked:
        for chunk in chunks:
            buffer += chunk
            while len(buffer) >= frame_size:
                frames.append(bytes(buffer[:frame_size]))
                del buffer[:frame_size]
        return frames, broken, len(buffer)
    body = frame_size - tail
    for chunk in chunks:
        if len(chunk) == chunk_size:
            if len(buffer) >= body:  # the closing piece never arrived
                broken += 1
                buffer.clear()
            buffer += chunk
        else:
            buffer += chunk
            if len(buffer) == frame_size:
                frames.append(bytes(buffer))
            else:
                broken += 1
            buffer.clear()
    return frames, broken, len(buffer)


def _timeline(frames, max_gap):
    """Yield (frames of silence to insert first, frame, warning) using sequence numbers."""
    expected = None
    for frame in frames:
        sequence = int.from_bytes(frame[:2], "big")
        gap, warning = 0, ""
        if expected is not None:
            gap = (sequence - expected) & 0xFFFF
            if gap > max_gap:
                gap, warning = 0, f"sequence jumped to {sequence}; no silence inserted"
        expected = (sequence + 1) & 0xFFFF
        yield gap, frame, warning


def decode_chunks(chunks, frame_size, chunk_size, sample_rate, decode_audio=True) -> DecodedAudio:
    """decode_audio=False only counts frames, which is much faster."""
    result = DecodedAudio(sample_rate=sample_rate)
    frames, result.bad_frames, leftover = assemble(chunks, frame_size, chunk_size)
    result.frames = len(frames)
    samples_per_frame = (frame_size - adpcm.HEADER) * 2
    silence = np.zeros(samples_per_frame, np.int16)
    pieces = []
    for gap, frame, warning in _timeline(frames, MAX_GAP_SECONDS * sample_rate // samples_per_frame):
        result.missing_frames += gap
        if warning:
            result.warnings.append(warning)
        if frame[5] >= len(adpcm.STEPS):
            result.bad_frames += 1
            if decode_audio:
                pieces += [silence] * (gap + 1)
        elif decode_audio:
            pieces += [silence] * gap
            pieces.append(adpcm.decode_frame(frame[:adpcm.HEADER], frame[adpcm.HEADER:]))
    if pieces:
        result.samples = np.concatenate(pieces)
    if leftover:
        result.warnings.append(f"trailing partial frame of {leftover} bytes was not decoded")
    if result.bad_frames:
        result.warnings.append(f"{result.bad_frames} damaged frame(s)")
    if result.missing_frames:
        result.warnings.append(f"{result.missing_frames} missing frame(s) replaced by silence")
    return result


def decode_session(capture, voice, session, decode_audio=True) -> DecodedAudio:
    if error := problem(voice, session):
        return DecodedAudio(sample_rate=session.sample_rate or DEFAULT_RATE, error=error)
    result = decode_chunks(collect(capture, session), voice.frame_size, voice.chunk_size,
                           session.sample_rate, decode_audio)
    return annotate(result, session)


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
