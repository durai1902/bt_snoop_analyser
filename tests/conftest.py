import struct
from pathlib import Path

import pytest

SAMPLE = Path(__file__).resolve().parent.parent / "test_data" / "btsnoop_hci.bin"


EPOCH = 0x00DCDDB30F2F8000  # BTSnoop value for 1 Jan 1970


def build(records, datalink=1002, magic=b"btsnoop\0", version=1):
    """records: (flags, timestamp, data) tuples. Small timestamps count from 1970."""
    out = struct.pack(">8sII", magic, version, datalink)
    for flags, ts, data in records:
        ts += EPOCH if ts < EPOCH else 0
        out += struct.pack(">IIIIq", len(data), len(data), flags, 0, ts) + data
    return out


@pytest.fixture
def make_capture(tmp_path):
    def make(content: bytes):
        path = tmp_path / "capture.bin"
        path.write_bytes(content)
        return path
    return make


@pytest.fixture
def sample():
    if not SAMPLE.exists():
        pytest.skip("sample capture not present")
    return SAMPLE
