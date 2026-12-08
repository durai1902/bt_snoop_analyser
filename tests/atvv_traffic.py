"""Synthetic ATVV traffic and a small reference IMA ADPCM encoder (high nibble first)."""
import struct

import numpy as np
from traffic import IN, OUT, att, connected

from btsnoop_analyzer.profiles.adpcm import INDEX, STEPS

TX, CONTROL, AUDIO = 0x33, 0x38, 0x35


def encode(samples, predictor=0, index=0, variant="shift"):
    """Reference encoder, written apart from the decoder: (bytes, predictor, index)."""
    nibbles = []
    for sample in samples:
        step = STEPS[index]
        difference, nibble = int(sample) - predictor, 0
        if difference < 0:
            nibble, difference = 8, -difference
        for bit, part in ((4, step), (2, step >> 1), (1, step >> 2)):
            if difference >= part:
                nibble |= bit
                difference -= part
        if variant == "shift":
            delta = step >> 3
            for bit, part in ((4, step), (2, step >> 1), (1, step >> 2)):
                delta += part if nibble & bit else 0
        else:
            delta = ((2 * (nibble & 7) + 1) * step) >> 3
        predictor = max(-32768, min(32767, predictor - delta if nibble & 8 else predictor + delta))
        index = max(0, min(88, index + INDEX[nibble]))
        nibbles.append(nibble)
    data = bytes(a << 4 | b for a, b in zip(nibbles[::2], nibbles[1::2]))
    return data, predictor, index


def sine(count, rate=16000, frequency=440):
    return (8000 * np.sin(2 * np.pi * frequency * np.arange(count) / rate)).astype(np.int16)


def frames(samples, payload=128, variant="shift"):
    out, predictor, index = [], 0, 0
    for n in range(len(samples) // (payload * 2)):
        header = struct.pack(">HBhB", n, 0, predictor, index)
        data, predictor, index = encode(
            samples[n * payload * 2:(n + 1) * payload * 2], predictor, index, variant)
        out.append(header + data)
    return out


def notify(handle, value):
    return att(IN, "1b" + struct.pack("<H", handle).hex() + value.hex())


def write(handle, value):
    return att(OUT, "12" + struct.pack("<H", handle).hex() + value.hex())


def chunks(frame, size=20):
    return [frame[i:i + size] for i in range(0, len(frame), size)]


def session(audio_frames, codec=2, version=0x0004, frame_size=134, chunk_size=20, tail=b""):
    """A whole connection: capability exchange and one voice session."""
    items = [connected(), write(TX, bytes.fromhex("0a00040003")),
             notify(CONTROL, struct.pack(">BHHHH", 0x0B, version, 3, frame_size, chunk_size))]
    if codec is not None:
        items.append(write(TX, struct.pack(">BHH", 0x0C, codec, 0)))
    items.append(notify(CONTROL, b"\x04"))
    for frame in audio_frames:
        items += [notify(AUDIO, c) for c in chunks(frame, chunk_size)]
    if tail:
        items.append(notify(AUDIO, tail))
    items.append(notify(CONTROL, b"\x00"))
    return items
