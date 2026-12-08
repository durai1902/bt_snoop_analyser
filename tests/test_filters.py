import pytest
from conftest import build
from traffic import IN, OUT, att, connected, records

from btsnoop_analyzer.core.capture import Capture
from btsnoop_analyzer.filters.engine import Context, FilterError, compile_filter
from btsnoop_analyzer.filters.search import find, matcher
from btsnoop_analyzer.filters.syntax import SYNTAX


@pytest.fixture
def capture(make_capture):
    items = [connected(), att(IN, "1b2500aa"), att(OUT, "12260001"), att(IN, "13"),
             (2, b"\x01\x03\x0c\x00")]
    return Capture(make_capture(build(records(items, step=1_000_000))))


def numbers(capture, text):
    return [i + 1 for i in compile_filter(text)(Context(capture)).nonzero()[0].tolist()]


@pytest.mark.parametrize("text,expected", [
    ("", [1, 2, 3, 4, 5]),
    ("hci.type == command", [5]),
    ("hci.type == acl && direction == out", [3]),
    ("att.opcode == 0x1B", [2]),
    ("att.opcode != 0x1B", [3, 4]),
    ("!(att.opcode == 0x1B)", [1, 3, 4, 5]),
    ("att.handle == 0x26", [3, 4]),
    ("hci.handle == 0x0040", [1, 2, 3, 4]),
    ("device.address == 11:22:33:44:55:66 and not att", [1]),
    ("protocol == GATT", [2, 3, 4]),
    ("protocol == hci", [1, 5]),
    ("hci.event == 0x3E && hci.le_subevent == 1", [1]),
    ("hci.opcode == 0x0C03 || frame.number <= 2", [1, 2, 5]),
    ("frame.time_relative >= 1 && frame.time_relative < 3", [2, 3]),
    ('info contains "write" && (direction == in or direction == out)', [3, 4]),
    ('data contains "25 00 aa"', [2]),
])
def test_filters(capture, text, expected):
    assert numbers(capture, text) == expected


def test_time_of_day(make_capture):
    from btsnoop_analyzer.core.timestamps import UNIX_EPOCH_DELTA_US
    start = UNIX_EPOCH_DELTA_US + 3600 * 1_000_000  # 01:00:00 UTC, 1 Jan 1970
    items = [(2, start + n * 1_000_000, b"\x01\x03\x0c\x00") for n in range(3)]
    capture = Capture(make_capture(build(items)))
    assert numbers(capture, 'frame.time >= "01:00:01"') == [2, 3]
    assert numbers(capture, 'frame.time == "1970-01-01 01:00:02"') == [3]


@pytest.mark.parametrize("text", [
    "att.opcode ==", "bogus == 1", "att.opcode == abc", "(att", "att smp", "hci.type < acl",
    "data contains zz", "device.address == 12", "((" * 200, '"x"', "att &", "frame.time == noon"])
def test_bad_filters_raise_filter_error(capture, text):
    with pytest.raises(FilterError):
        numbers(capture, text)


def test_documented_examples_compile():
    for line in SYNTAX.split("EXAMPLES")[1].strip().splitlines():
        compile_filter(line.strip())


def test_search_wraps_both_ways(capture):
    rows = range(len(capture))
    assert find(rows, 0, 1, matcher(capture, "write request")) == 2
    assert find(rows, 0, -1, matcher(capture, "reset")) == 4
    assert find(rows, 2, 1, matcher(capture, "hex:2500")) == 1
    assert find(rows, 0, 1, matcher(capture, "absent")) == -1
