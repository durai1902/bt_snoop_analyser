"""IMA/DVI 4-bit ADPCM, as framed by ATVV v0.4.

Nibble order is HIGH nibble first. Evidence, from a real ATVV v0.4 capture: every
frame header carries the encoder's predictor and step index, so with the right
order the decoder's state after one frame equals the next frame's header. High
first matched all 2415 consecutive frame pairs; low first matched only 13 of the
predictors. (Smoothness of the output does not tell the two orders apart.)
"""
import numpy as np

HEADER = 6  # sequence u16 BE, remote id u8, predictor s16 BE, step index u8
STEPS = (
    7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45, 50, 55, 60, 66,
    73, 80, 88, 97, 107, 118, 130, 143, 157, 173, 190, 209, 230, 253, 279, 307, 337, 371, 408,
    449, 494, 544, 598, 658, 724, 796, 876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066,
    2272, 2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358, 5894, 6484, 7132, 7845, 8630,
    9493, 10442, 11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794,
    32767)
INDEX = (-1, -1, -1, -1, 2, 4, 6, 8) * 2


def decode(payload: bytes, predictor: int, index: int, high_first=True):
    """Return (int16 samples, final predictor, final step index)."""
    if not 0 <= index < len(STEPS):
        raise ValueError(f"step index {index} is out of range")
    out = []
    for byte in payload:
        pair = (byte >> 4, byte & 15) if high_first else (byte & 15, byte >> 4)
        for nibble in pair:
            step = STEPS[index]
            difference = step >> 3
            if nibble & 4:
                difference += step
            if nibble & 2:
                difference += step >> 1
            if nibble & 1:
                difference += step >> 2
            predictor += -difference if nibble & 8 else difference
            predictor = max(-32768, min(32767, predictor))
            index = max(0, min(88, index + INDEX[nibble]))
            out.append(predictor)
    return np.array(out, dtype=np.int16), predictor, index


def decode_frame(header: bytes, payload: bytes, high_first=True) -> np.ndarray:
    """Decode one frame starting from the state in its header. Raises ValueError."""
    if len(header) != HEADER:
        raise ValueError("frame header is truncated")
    predictor = int.from_bytes(header[3:5], "big", signed=True)
    return decode(payload, predictor, header[5], high_first)[0]
