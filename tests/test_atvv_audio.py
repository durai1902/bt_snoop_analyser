import random
import wave

import numpy as np
import pytest
from atvv_traffic import AUDIO, CONTROL, chunks, frames, notify, session, sine
from conftest import build
from traffic import records

from btsnoop_analyzer.analysis.issues import detect
from btsnoop_analyzer.core.capture import Capture
from btsnoop_analyzer.profiles import atvv_audio
from btsnoop_analyzer.profiles.atvv import capability_fields

SINE = sine(256 * 10)


def decode(make_capture, items):
    capture = Capture(make_capture(build(records(items))))
    voice, = capture.analysis.voice.voices.values()
    first = voice.sessions[0]
    return atvv_audio.decode_session(capture, voice, first), voice, first, capture


def test_decodes_session(make_capture):
    audio, voice, first, _ = decode(make_capture, session(frames(SINE)))
    assert (voice.version, voice.frame_size, voice.chunk_size) == (4, 134, 20)
    assert (first.codec, first.sample_rate, len(first.packets)) == (2, 16000, 70)
    assert (audio.frames, audio.missing_frames, audio.bad_frames) == (10, 0, 0)
    assert len(audio.samples) == 2560 and not audio.warnings
    assert np.corrcoef(SINE, audio.samples)[0, 1] > 0.99


def test_codec_fallbacks(make_capture):
    audio, *_ = decode(make_capture, session(frames(SINE), codec=None))
    assert audio.sample_rate == 8000 and "8 kHz assumed" in audio.warnings[0]
    audio, *_ = decode(make_capture, session(frames(SINE), codec=9))
    assert not audio.decodable and "unknown codec" in audio.error


def test_missing_frame_becomes_silence(make_capture):
    sent = frames(SINE)
    del sent[3:5]
    audio, *_ = decode(make_capture, session(sent))
    assert (audio.frames, audio.missing_frames, len(audio.samples)) == (8, 2, 2560)
    assert not audio.samples[3 * 256:5 * 256].any()


@pytest.mark.parametrize("lost", [0, 3, 6])
def test_lost_notification_costs_only_its_frame(make_capture, lost):
    items = session(frames(SINE))
    del items[5 + 4 * 7 + lost]  # a piece of the fifth frame
    audio, *_ = decode(make_capture, items)
    assert (audio.frames, audio.bad_frames, audio.missing_frames) == (9, 1, 1)
    assert np.corrcoef(SINE[5 * 256:], audio.samples[5 * 256:])[0, 1] > 0.99


def test_sequence_wraps_and_wild_jumps_are_not_filled():
    sent = frames(sine(256 * 4))
    wrapped = [n.to_bytes(2, "big") + f[2:] for n, f in zip((65534, 65535, 0, 1), sent)]
    audio = atvv_audio.decode_chunks([c for f in wrapped for c in chunks(f)], 134, 20, 16000)
    assert (audio.missing_frames, len(audio.samples)) == (0, 1024)
    jumped = sent[:2] + [b"\x00\x00" + sent[2][2:]]
    audio = atvv_audio.decode_chunks([c for f in jumped for c in chunks(f)], 134, 20, 16000)
    assert audio.missing_frames == 0 and "jumped" in audio.warnings[0]


def test_partial_frame_warning(make_capture):
    audio, *_ = decode(make_capture, session(frames(SINE), tail=b"\x01" * 20))
    assert len(audio.samples) == 2560
    assert "partial frame of 20 bytes" in audio.warnings[0]


def test_other_sizes_including_a_tiny_tail(make_capture):
    sent = frames(sine(2 * 58 * 4), payload=58)  # 64-byte frames in 20-byte pieces: tail 4
    audio, *_ = decode(make_capture, session(sent, frame_size=64))
    assert (audio.frames, len(audio.samples)) == (4, 464)


def test_version_1_is_not_decoded(make_capture, tmp_path):
    items = session(frames(SINE), version=0x0100)
    items[1] = (0, items[1][1])
    audio, *_ = decode(make_capture, items)
    assert audio.error == "not decodable (ATVV version 1.0)" and not len(audio.samples)
    with pytest.raises(ValueError):
        atvv_audio.write_wav(tmp_path / "x.wav", audio)


def test_start_without_stop_begins_a_new_session(make_capture):
    items = session(frames(SINE))[:-1] + [notify(CONTROL, b"\x04")]
    items += [notify(AUDIO, c) for c in chunks(frames(SINE)[0])]
    capture = Capture(make_capture(build(records(items))))
    voice, = capture.analysis.voice.voices.values()
    assert [len(s.packets) for s in voice.sessions] == [70, 7]


def test_wav_file(make_capture, tmp_path):
    audio, _, _, capture = decode(make_capture, session(frames(SINE)))
    out = tmp_path / "a.wav"
    atvv_audio.write_wav(out, audio)
    with wave.open(str(out)) as w:
        assert (w.getnchannels(), w.getsampwidth(), w.getframerate(), w.getnframes()) == (
            1, 2, 16000, 2560)
    with pytest.raises(ValueError):
        atvv_audio.write_wav(capture.reader.path, audio, protect=capture.reader.path)


def test_random_bytes_never_raise():
    rng = random.Random(3)
    for _ in range(3000):
        frame, chunk = rng.randint(7, 200), rng.randint(0, 40)
        data = [rng.randbytes(rng.choice([chunk, rng.randint(0, 60)]))
                for _ in range(rng.randint(0, 20))]
        audio = atvv_audio.decode_chunks(data, frame, chunk, 16000)
        assert len(audio.samples) % ((frame - 6) * 2) == 0


def values(hex_text):
    return {name: value for name, value, _ in capability_fields(bytes.fromhex(hex_text))}


def test_capability_fields():
    assert values("0a00040003") == {
        "message": "GET_CAPS", "version": "0.4",
        "supported codecs": "ADPCM 8 kHz, ADPCM 16 kHz"}
    response = values("0b0004000200860014")
    assert response["supported codecs"] == "ADPCM 16 kHz"
    assert (response["bytes per frame"], response["bytes per characteristic"]) == ("134", "20")


def test_capability_fields_unknown_or_short():
    other = values("0b0100030300a00000")
    assert other["version"] == "1.0" and set(other) == {"message", "version", "not decoded"}
    assert values("0b00040003 00".replace(" ", ""))["not decoded"] == "-"
    assert capability_fields(b"") == [] == capability_fields(b"\x04")


@pytest.mark.parametrize("codec, conflicts", [(2, 1), (1, 0)])
def test_sampling_rate_conflict_issue(make_capture, codec, conflicts):
    items = session(frames(SINE), codec=codec)
    items[2] = notify(CONTROL, bytes.fromhex("0b0004000100860014"))  # advertises 8 kHz only
    capture = Capture(make_capture(build(records(items))))
    found = [x for x in detect(capture) if x.title.startswith("Voice sampling rate conflict")]
    assert len(found) == conflicts
