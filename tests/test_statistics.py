from conftest import build
from traffic import IN, OUT, att, connected, records

from btsnoop_analyzer.analysis.statistics import DISTRIBUTIONS, GRIDS, Statistics
from btsnoop_analyzer.core.capture import Capture


def test_rates_and_ranges(make_capture):
    items = records([att(IN, "1b0100aa"), att(OUT, "520100"), att(IN, "1b0100bbcc")],
                    step=600_000)  # 0, 0.6 and 1.2 s
    s = Statistics(Capture(make_capture(build(items))))
    r = s.rates(1.0)
    assert list(r.packets_in) == [1, 1] and list(r.packets_out) == [1, 0]
    assert r.bytes_in.sum() * r.interval == s.lengths[s.received].sum()
    assert list(s.in_range(0.5, 1.0)) == [1]
    assert s.rates(0.5).packets_in.max() == 2  # per second, not per bin


def test_empty_capture(make_capture):
    s = Statistics(Capture(make_capture(build([]))))
    assert len(s.rates(1.0).time) == 0
    for method, label in {**DISTRIBUTIONS, **GRIDS}.values():
        assert s.table(getattr(s, method)(), label).rows == []


def test_huge_time_span_is_bounded(make_capture):
    items = [(1, 0, b"\x04\x10\x01\x00"), (1, 10**15, b"\x04\x10\x01\x00")]
    s = Statistics(Capture(make_capture(build(items))))
    assert len(s.rates(0.01).time) <= 200_001


def test_sample_totals_agree(sample):
    capture = Capture(sample)
    s = Statistics(capture)
    count = lambda groups: sum(len(g.packets) for g in groups)  # noqa: E731
    assert count(s.hci_types()) == count(s.protocols()) == count(s.packet_sizes()) == len(capture)
    assert count(s.commands_and_events()) == count(s.hci_opcodes()) + count(s.hci_events())
    assert count(s.att_opcodes()) == 17169
    assert count(s.device_traffic()) == 17171
    for interval in (0.01, 1.0, 60.0):
        r = s.rates(interval)
        assert round((r.packets_in + r.packets_out).sum() * r.interval) == len(capture)
        assert round((r.bytes_in + r.bytes_out).sum() * r.interval) == s.lengths.sum()
