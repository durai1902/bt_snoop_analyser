import struct

import pytest
from conftest import build

from btsnoop_analyzer.core.capture import Capture
from btsnoop_analyzer.core.reader import BtsnoopError, BtsnoopReader, Cancelled
from btsnoop_analyzer.core.timestamps import UNIX_EPOCH_DELTA_US, format_timestamp

RESET = bytes.fromhex("01030c00")


def test_reads_records_and_raw_bytes(make_capture):
    reader = BtsnoopReader(make_capture(build([(2, 10, RESET), (3, 20, b"\x04\x10\x01\x00")])))
    assert len(reader) == 2
    assert reader.data(0) == RESET
    assert list(reader.offsets) == [16, 16 + 24 + 4]
    assert not reader.errors


def test_timestamp_epoch():
    assert format_timestamp(UNIX_EPOCH_DELTA_US) == "1970-01-01 00:00:00.000000"
    assert format_timestamp(2**63 - 1).startswith("invalid")


@pytest.mark.parametrize("content", [
    b"", b"btsnoop\0", build([], magic=b"notsnoop"), build([], version=2), build([], datalink=9999)])
def test_rejects_unusable_files(make_capture, content):
    with pytest.raises(BtsnoopError):
        BtsnoopReader(make_capture(content))


@pytest.mark.parametrize("cut,records,present", [(2, 2, 2), (4 + 10, 1, None)])
def test_truncation(make_capture, cut, records, present):
    content = build([(2, 1, RESET), (2, 2, RESET)])
    reader = BtsnoopReader(make_capture(content[:-cut]))
    assert len(reader) == records
    assert len(reader.errors) == 1 and reader.errors[0].record == 2
    if present is not None:
        assert len(reader.data(1)) == present


def test_included_longer_than_original(make_capture):
    content = build([]) + struct.pack(">IIIIq", 1, 4, 2, 0, 0) + RESET
    assert len(BtsnoopReader(make_capture(content)).errors) == 1


def test_empty_and_unknown_packets_do_not_fail(make_capture):
    capture = Capture(make_capture(build([(0, 0, b""), (0, 1, b"\x09\x01"), (0, 2, b"\x02")])))
    for i in range(len(capture)):
        assert capture.info(i)
        assert capture.decode(i).errors


def test_h1_type_comes_from_flags(make_capture):
    capture = Capture(make_capture(build([(2, 0, RESET[1:])], datalink=1001)))
    assert capture.info(0) == "Reset"
    assert capture.decode(0).fields[0].children[0].offset == 0


def test_cancel(make_capture):
    path = make_capture(build([(2, i, RESET) for i in range(6000)]))
    with pytest.raises(Cancelled):
        Capture(path, cancelled=lambda: True)
