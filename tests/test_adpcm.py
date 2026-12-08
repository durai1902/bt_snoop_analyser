import struct

import numpy as np
import pytest
from atvv_traffic import encode, frames, sine

from btsnoop_analyzer.profiles import adpcm


def test_sine_round_trip():
    original = sine(1024)
    decoded = np.concatenate([adpcm.decode_frame(f[:6], f[6:]) for f in frames(original)])
    assert len(decoded) == 1024
    assert np.corrcoef(original, decoded)[0, 1] > 0.99
    wrong = np.concatenate([adpcm.decode_frame(f[:6], f[6:], high_first=False)
                            for f in frames(original)])
    assert np.corrcoef(original, wrong)[0, 1] < np.corrcoef(original, decoded)[0, 1]


def test_header_predictor_and_step_are_used():
    silence = b"\x00" * 4
    low = adpcm.decode_frame(struct.pack(">HBhB", 0, 0, -1000, 0), silence)
    assert np.all(np.abs(low + 1000) < 20)
    data = b"\x70" * 4
    small = adpcm.decode_frame(struct.pack(">HBhB", 0, 0, 0, 0), data)
    large = adpcm.decode_frame(struct.pack(">HBhB", 0, 0, 0, 60), data)
    assert abs(int(large[0])) > abs(int(small[0])) * 10


def test_encoder_state_matches_decoder_state():
    data, predictor, index = encode(sine(256))
    assert adpcm.decode(data, 0, 0)[1:] == (predictor, index)


@pytest.mark.parametrize("header", [b"\x00" * 5, struct.pack(">HBhB", 0, 0, 0, 89)])
def test_invalid_header(header):
    with pytest.raises(ValueError):
        adpcm.decode_frame(header, b"\x00")
