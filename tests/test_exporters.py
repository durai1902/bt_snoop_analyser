import csv
import json
import struct

import pytest
from conftest import build
from traffic import IN, OUT, acl, att, connected, event, l2cap, records

from btsnoop_analyzer.analysis.issues import detect
from btsnoop_analyzer.core.capture import Capture
from btsnoop_analyzer.exporters import csv_exporter, html_report, json_exporter
from btsnoop_analyzer.exporters.common import ExportCancelled

SECRET = bytes(range(0xA0, 0xB0))


def command(opcode, params):
    return (2, b"\x01" + struct.pack("<HB", opcode, len(params)) + params)


def secret_traffic():
    """Every message type that carries a secret, including fragmented ones."""
    smp = struct.pack("<HH", 17, 6) + b"\x06" + SECRET
    return [
        connected(),
        command(0x2019, b"\x40\x00" + SECRET[:10] + SECRET),
        command(0x201A, b"\x40\x00" + SECRET),
        command(0x2027, b"\x00" + b"\x11" * 6 + SECRET + SECRET),
        command(0x040B, b"\x11" * 6 + SECRET),
        command(0x040D, b"\x11" * 6 + b"\x10" + SECRET),
        command(0x0C11, b"\x01" + b"\x11" * 6 + SECRET),
        command(0x2017, SECRET + SECRET),
        event(0x18, b"\x11" * 6 + SECRET + b"\x04"),
        event(0x15, b"\x01" + b"\x11" * 6 + SECRET),
        event(0x0E, b"\x01\x18\x20\x00" + SECRET[:8]),
        event(0x3E, b"\x05\x40\x00" + SECRET[:10]),
        event(0x3E, b"\x09\x00" + SECRET + SECRET),
        l2cap(IN, 6, b"\x06" + SECRET),
        l2cap(OUT, 6, b"\x08" + SECRET),
        acl(IN, smp[:9]), acl(IN, smp[9:], start=False),
        acl(OUT, smp[:9]),  # never completed
        acl(IN, SECRET, start=False),  # continuation without a start
    ]


def assert_no_secret(text):
    # any 4 consecutive key bytes, in the hex form used by all exports
    for n in range(len(SECRET) - 3):
        assert SECRET[n:n + 4].hex(" ") not in text.lower()


@pytest.fixture
def secrets(make_capture):
    return Capture(make_capture(build(records(secret_traffic()))))


@pytest.mark.parametrize("module", [csv_exporter, json_exporter])
def test_keys_are_masked_by_default(secrets, tmp_path, module):
    out = tmp_path / "out"
    module.export_packets(secrets, range(len(secrets)), out)
    assert_no_secret(out.read_text())


def test_keys_included_on_request_and_original_untouched(secrets, tmp_path):
    out = tmp_path / "out.json"
    before = secrets.reader.path.read_bytes()
    json_exporter.export_packets(secrets, [1], out, include_keys=True)
    packet, = json.loads(out.read_text())["packets"]
    assert SECRET.hex(" ") in packet["bytes"]
    assert secrets.reader.path.read_bytes() == before


def test_json_fields_say_masked(secrets, tmp_path):
    out = tmp_path / "out.json"
    json_exporter.export_packets(secrets, [1], out)
    fields = json.loads(out.read_text())["packets"][0]["fields"][1]["fields"]
    key = next(f for f in fields if f["name"] == "Long Term Key")
    assert (key["value"], key["raw"]) == ("<masked>", "<masked>")


def test_attribute_values_can_be_masked(make_capture, tmp_path):
    capture = Capture(make_capture(build(records([att(IN, "1b3500deadbeefcafe")]))))
    out = tmp_path / "out.csv"
    for include_keys in (False, True):
        csv_exporter.export_packets(capture, [0], out, include_keys, mask_values=True)
        assert "de ad" not in out.read_text() and "1b 35 00 00" in out.read_text()
    csv_exporter.export_packets(capture, [0], out)
    assert "de ad be ef" in out.read_text()


def test_hostile_device_name_is_neutralised(make_capture, tmp_path):
    name = b"<script>x</script>"
    report = bytes([2, 1, 0, 0]) + b"\x11" * 6
    data = bytes([len(name) + 1, 9]) + name
    items = [event(0x3E, report + bytes([len(data)]) + data + b"\xc0"), connected(peer="11" * 6)]
    capture = Capture(make_capture(build(records(items))))
    text = html_report.render(capture, detect(capture))
    assert "<script>" not in text and "&lt;script&gt;" in text
    assert csv_exporter.safe("=HYPERLINK(1)") == "'=HYPERLINK(1)"


def test_never_overwrites_the_capture_and_cancel_leaves_nothing(secrets, tmp_path):
    with pytest.raises(ValueError):
        csv_exporter.export_packets(secrets, [0], secrets.reader.path)
    out = tmp_path / "out.csv"
    with pytest.raises(ExportCancelled):
        csv_exporter.export_packets(secrets, range(5), out, progress=lambda *_: False)
    assert not out.exists() and not list(tmp_path.glob("*.part"))


def test_sample_exports(sample, tmp_path):
    capture = Capture(sample)
    issues = detect(capture)
    out = tmp_path / "packets.csv"
    csv_exporter.export_packets(capture, range(len(capture)), out)
    rows = list(csv.DictReader(out.open()))
    assert len(rows) == len(capture)
    ltk_command = capture.by_code[1, 0x2019][0]
    assert capture.data(ltk_command)[-16:].hex(" ") not in out.read_text()

    json_exporter.export_issues(capture, issues, tmp_path / "i.json")
    csv_exporter.export_issues(capture, issues, tmp_path / "i.csv")
    assert len(json.loads((tmp_path / "i.json").read_text())) == 6
    json_exporter.export_statistics(capture, tmp_path / "s.json")
    csv_exporter.export_statistics(capture, tmp_path / "s.csv")
    html_report.export_report(capture, issues, tmp_path / "r.html")
    report = (tmp_path / "r.html").read_text()
    for heading in ("Capture information", "Packet statistics", "Connection summary",
                    "GATT summary", "Important events", "Detected issues (6)"):
        assert heading in report
    assert capture.data(ltk_command)[-16:].hex(" ") not in report
