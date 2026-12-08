"""IMA/DVI 4-bit ADPCM, as framed by ATVV v0.4.

Nibble order is HIGH nibble first. Every frame header carries the encoder's
predictor and step index, so with the right decoder the state after one frame
equals the next frame's header. That check settles the nibble order, and also
which of two step-difference roundings a remote uses:

  shift     step>>3, plus step, step>>1, step>>2 for code bits 4, 2, 1
  multiply  ((2 * (code & 7) + 1) * step) >> 3
"""
import numpy as np

HEADER = 6  # sequence u16 BE, remote id u8, predictor s16 BE, step index u8
VARIANTS = ("shift", "multiply")
STEPS = (
    7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45, 50, 55, 60, 66,
    73, 80, 88, 97, 107, 118, 130, 143, 157, 173, 190, 209, 230, 253, 279, 307, 337, 371, 408,
    449, 494, 544, 598, 658, 724, 796, 876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066,
    2272, 2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358, 5894, 6484, 7132, 7845, 8630,
    9493, 10442, 11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794,
    32767)
INDEX = (-1, -1, -1, -1, 2, 4, 6, 8) * 2




def _difference(step, code, variant):
    if variant == "multiply":
        return ((2 * (code & 7) + 1) * step) >> 3
    return ((step >> 3) + (step if code & 4 else 0) + (step >> 1 if code & 2 else 0)
            + (step >> 2 if code & 1 else 0))


# signed predictor change for every (step index, nibble), so decoding is a table walk
DELTAS = {v: tuple(tuple((-1 if n & 8 else 1) * _difference(step, n, v) for n in range(16))
                   for step in STEPS) for v in VARIANTS}


def decode_frame(payload: bytes, predictor: int, step_index: int, variant="shift",
                 high_first=True):
    """Return (int16 samples, end predictor, end step index). Out-of-range state is clamped."""
    table = DELTAS[variant]
    predictor = max(-32768, min(32767, predictor))
    index = max(0, min(88, step_index))
    out = []
    for byte in payload:
        for nibble in ((byte >> 4, byte & 15) if high_first else (byte & 15, byte >> 4)):
            predictor += table[index][nibble]
            if predictor > 32767:
                predictor = 32767
            elif predictor < -32768:
                predictor = -32768
            index += INDEX[nibble]
            if index < 0:
                index = 0
            elif index > 88:
                index = 88
            out.append(predictor)
    return np.array(out, dtype=np.int16), predictor, index
