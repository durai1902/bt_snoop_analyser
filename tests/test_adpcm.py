import numpy as np
import pytest
from atvv_traffic import encode, frames, sine

from btsnoop_analyzer.profiles import adpcm


def decode(frame, **options):
    return adpcm.decode_frame(frame[6:], int.from_bytes(frame[3:5], "big", signed=True),
                              frame[5], **options)[0]


@pytest.mark.parametrize("variant", adpcm.VARIANTS)
def test_sine_round_trip(variant):
    original = sine(1024)
    sent = frames(original, variant=variant)
    decoded = np.concatenate([decode(f, variant=variant) for f in sent])
    assert np.corrcoef(original, decoded)[0, 1] > 0.99
    wrong = np.concatenate([decode(f, variant=variant, high_first=False) for f in sent])
    assert np.corrcoef(original, wrong)[0, 1] < np.corrcoef(original, decoded)[0, 1]


@pytest.mark.parametrize("variant", adpcm.VARIANTS)
def test_encoder_state_matches_decoder_state(variant):
    data, predictor, index = encode(sine(256), variant=variant)
    assert adpcm.decode_frame(data, 0, 0, variant)[1:] == (predictor, index)


def test_state_is_used_and_clamped():
    assert np.all(np.abs(adpcm.decode_frame(bytes(4), -1000, 0)[0] + 1000) < 20)
    samples, predictor, index = adpcm.decode_frame(b"\x77" * 20, 99999, 200)
    assert (predictor, index) == (32767, 88) and len(samples) == 40
