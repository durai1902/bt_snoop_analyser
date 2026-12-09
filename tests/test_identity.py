"""Device identity: PnP ID, Device Information, version events, advertising and EIR."""
import struct

import pytest
from conftest import build
from traffic import (IN, OUT, adv_data, att, characteristic, connected, disconnected, event,
                     extended_report, legacy_report, pnp, read, records)

from btsnoop_analyzer.analysis.identity import product_version, version_name
from btsnoop_analyzer.analysis.issues import detect
from btsnoop_analyzer.core.capture import Capture
from btsnoop_analyzer.decoders.field import flatten
from btsnoop_analyzer.filters.engine import Context, compile_filter

ENCRYPTED = event(0x08, bytes.fromhex("00400001"))
PEER = "665544332211"


def load(make_capture, items):
    return Capture(make_capture(build(records(items))))


def facts(capture, group=None, peer=PEER):
    device = capture.analysis.tracker.devices[peer.upper() if ":" in peer else
                                              ":".join(peer[i:i + 2] for i in range(10, -1, -2))]
    return [f for f in device.identity.facts if group in (None, f.group)]


def by_name(found):
    return {f.name: f for f in found}


def test_pnp_id_confirmed_by_discovery(make_capture):
    capture = load(make_capture, [connected(), *characteristic(0x2A50, 0x000B, 0x000C),
                                  *read(0x000C, pnp())])
    found = by_name(facts(capture, "PnP ID"))
    assert [f.value for f in found.values()] == [
        "1 (Bluetooth SIG)", "0x057A", "0x00C8", "3.0.4 (0x0304)"]
    assert {f.basis for f in found.values()} == {"confirmed"}
    assert {(f.packet, f.handle, f.source) for f in found.values()} == {(4, 0x000C, "GATT 0x2A50")}
    assert found["vendor ID"].number == 0x057A and found["product version"].number == 0x0304
    assert found["vendor ID"].tag == "GATT 0x2A50 · confirmed · handle 0x000C · packet 5"


def test_pnp_id_carried_over_and_changed(make_capture):
    discovery = characteristic(0x2A50, 0x000B, 0x000C)
    items = [connected(), ENCRYPTED, *discovery, *read(0x000C, pnp()), disconnected(),
             connected(), *read(0x000C, pnp(version=0x0305))]
    capture = load(make_capture, items)
    device = capture.analysis.tracker.devices["11:22:33:44:55:66"]
    history = device.identity.history("product version")
    assert [(f.value, f.basis) for f in history] == [
        ("3.0.4 (0x0304)", "confirmed"), ("3.0.5 (0x0305)", "carried over")]
    assert device.identity.changed(history[0]) == 2
    assert [f.name for f in device.identity.groups()[0][1]] == [
        "vendor ID source", "vendor ID", "product ID", "product version"]
    assert device.identity.groups()[0][1][-1].value == "3.0.5 (0x0305)"  # newest is shown
    found = [i for i in detect(capture) if i.title == "Device identity changed"]
    assert len(found) == 1 and found[0].severity == "Info" and found[0].category == "Devices"
    assert any("3.0.4" in line and "3.0.5" in line for line in found[0].evidence)


def test_identical_value_after_reconnection_adds_nothing(make_capture):
    items = [connected(), ENCRYPTED, *characteristic(0x2A50, 0x000B, 0x000C),
             *read(0x000C, pnp()), disconnected(), connected(), *read(0x000C, pnp())]
    capture = load(make_capture, items)
    found = facts(capture, "PnP ID")
    assert len(found) == 4 and found[0].packet == 5 and found[0].repeats == [len(capture) - 1]
    assert not [i for i in detect(capture) if i.title == "Device identity changed"]


def test_pnp_id_inferred_only_from_a_matching_unknown_read(make_capture):
    inferred = load(make_capture, [connected(), *read(0x000B, pnp(source=2, vendor=0x1234))])
    found = by_name(facts(inferred, "PnP ID"))
    assert found["vendor ID"].basis == "inferred" and found["vendor ID"].value == "0x1234"
    assert "2 (USB Implementer's Forum)" in found["vendor ID source"].value
    assert "not discovered" in found["vendor ID"].note()
    for value in (pnp(source=0), pnp(source=3), pnp()[:6], pnp() + b"\0"):
        assert not facts(load(make_capture, [connected(), *read(0x000B, value)]))
    # a notification is not a Read Response
    assert not facts(load(make_capture, [connected(), att(IN, "1b0b00" + pnp().hex())]))
    # a handle known to be another characteristic is never inferred
    other = [connected(), *characteristic(0x2A19, 0x0010, 0x0011), *read(0x0011, pnp())]
    assert not facts(load(make_capture, other))
    # nor is a read of the declaration of the PnP ID characteristic itself
    declaration = [connected(), *characteristic(0x2A50, 0x000B, 0x000C), *read(0x000B, pnp())]
    assert not facts(load(make_capture, declaration))


def test_read_by_type_response_is_confirmed(make_capture):
    entry = struct.pack("<H", 0x000C) + pnp()
    items = [connected(), att(OUT, "08010 0ffff502a".replace(" ", "")),
             att(IN, "0909" + entry.hex())]
    capture = load(make_capture, items)
    found = by_name(facts(capture, "PnP ID"))
    assert found["product ID"].basis == "confirmed" and found["product ID"].handle == 0x000C
    # an unknown handle in a Read By Type response is never inferred
    unknown = load(make_capture, [connected(), att(OUT, "080100ffff0000"[:-4] + "0b00"),
                                  att(IN, "0909" + entry.hex())])
    assert not by_name(facts(unknown)) or all(f.basis != "inferred" for f in facts(unknown))


def test_read_blob_is_reassembled(make_capture):
    value = pnp()
    items = [connected(), *characteristic(0x2A50, 0x000B, 0x000C),
             att(OUT, "0a0c00"), att(IN, "0b" + value[:3].hex()),
             att(OUT, "0c0c000300"), att(IN, "0d" + value[3:].hex())]
    capture = load(make_capture, items)
    found = by_name(facts(capture, "PnP ID"))
    assert found["product version"].value == "3.0.4 (0x0304)"
    assert found["product version"].packet == len(capture) - 1  # the Blob response
    # a short value that never completes gives nothing
    assert not facts(load(make_capture, items[:-2]), "PnP ID")


def test_read_multiple_only_when_the_split_is_certain(make_capture):
    discovery = [*characteristic(0x2A50, 0x000B, 0x000C), *characteristic(0x2A28, 0x000D, 0x000E)]
    value = pnp() + b"1.2\0"
    items = [connected(), *discovery, att(OUT, "0e0c000e00"), att(IN, "0f" + value.hex())]
    found = by_name(facts(load(make_capture, items)))
    assert found["product ID"].value == "0x00C8" and found["software revision"].value == "1.2"
    # two variable-length strings cannot be told apart
    strings = [*characteristic(0x2A28, 0x000D, 0x000E), *characteristic(0x2A26, 0x000F, 0x0010)]
    both = [connected(), *strings, att(OUT, "0e0e001000"), att(IN, "0f" + b"abcd".hex())]
    assert not facts(load(make_capture, both))


def test_device_information_strings(make_capture):
    discovery = [*characteristic(0x2A28, 0x000D, 0x000E), *characteristic(0x2A29, 0x000F, 0x0010),
                 *characteristic(0x2A25, 0x0011, 0x0012), *characteristic(0x2A23, 0x0013, 0x0014)]
    items = [connected(), *discovery, *read(0x000E, b"5.0.2\0\0"), *read(0x0010, bytes([0xFF, 0xFE])),
             *read(0x0012, b"\0"), *read(0x0014, bytes.fromhex("1122334455667788"))]
    found = by_name(facts(load(make_capture, items), "Device Information"))
    assert found["software revision"].value == "5.0.2"
    assert found["software revision"].source == "GATT 0x2A28" and found["software revision"].handle == 0x000E
    assert found["manufacturer name"].value == "ff fe"  # not text: shown as hex
    assert "serial number" not in found  # empty after removing NULs
    assert found["system ID identifier"].value == "0x5544332211"
    assert found["system ID OUI"].value == "0x887766"
    assert found["system ID OUI"].raw == "66 77 88"


def test_strings_are_not_inferred_without_a_known_handle(make_capture):
    assert not facts(load(make_capture, [connected(), *read(0x000E, b"5.0.2")]))


def test_version_formatting():
    assert product_version(0x0110) == "1.1.0 (0x0110)"
    assert product_version(0x0304) == "3.0.4 (0x0304)"
    assert product_version(0x0304, raw=False) == "3.0.4"
    assert version_name(12) == "12 (Bluetooth 5.3)" and version_name(99) == "99"
    assert version_name(6) == "6 (Bluetooth 4.0)" and version_name(14) == "14 (Bluetooth 6.0)"


def test_controller_versions(make_capture):
    local = event(0x0E, bytes([1, 0x01, 0x10, 0, 0x0A, 0x34, 0x12, 0x0A, 0x46, 0x00, 0x01, 0x00]))
    address = event(0x0E, bytes([1, 0x09, 0x10, 0]) + bytes.fromhex("0c1d49395438"))
    remote = event(0x0C, bytes([0]) + struct.pack("<H", 0x40) + bytes([12])
                   + struct.pack("<HH", 0x0211, 0x4103))
    unknown = event(0x0C, bytes([0]) + struct.pack("<H", 0x40) + bytes([99])
                    + struct.pack("<HH", 0x0211, 1))
    capture = load(make_capture, [local, address, connected(), remote])
    tracker = capture.analysis.tracker
    mine = by_name(tracker.local.identity.facts)
    assert mine["HCI version"].value == "10 (Bluetooth 5.1)" and mine["LMP version"].packet == 0
    assert mine["company"].value == "0x0046 MediaTek"
    assert mine["company"].tag == "Local Version · packet 1"
    theirs = by_name(facts(capture, "Controller Version"))
    assert theirs["LMP version"].value == "12 (Bluetooth 5.3)"
    assert theirs["company"].value == "0x0211 Telink" and theirs["company"].packet == 3
    assert theirs["LMP subversion"].value == "0x4103" and theirs["LMP version"].basis == ""
    assert tracker.devices["11:22:33:44:55:66"].properties["LMP version"] == "12 (Bluetooth 5.3)"
    assert by_name(facts(load(make_capture, [connected(), unknown])))["LMP version"].value == "99"
    # the PnP vendor ID and the controller company are different things
    assert not [f for f in facts(capture) if f.group == "PnP ID"]


def test_extended_advertising_reports(make_capture):
    data = adv_data((0x09, b"Remote"), (0x19, bytes([0x80, 0x01])),
                    (0xFF, bytes([0x11, 0x02, 1, 2, 3])))
    capture = load(make_capture, [extended_report(data), extended_report(data),
                                  legacy_report(adv_data((0x19, bytes([0xC1, 0x03]))),
                                                peer="AABBCCDDEEFF")])
    tracker = capture.analysis.tracker
    assert tracker.extended_reports == 2
    device = tracker.devices["11:22:33:44:55:66"]
    assert device.name == "Remote" and device.advertising_reports == 2
    found = by_name(device.identity.facts)
    assert found["appearance"].value == "0x0180 (Remote Control)" and found["appearance"].packet == 0
    assert found["manufacturer data company"].value == "0x0211 Telink"
    assert found["appearance"].repeats == [1]
    assert tracker.devices["FF:EE:DD:CC:BB:AA"].identity.facts[0].value == "0x03C1 (Human Interface Device)"
    names = [f.name for f in flatten(capture.decode(0).fields)]
    assert "Appearance" in names and "Manufacturer Specific Data" in names


@pytest.mark.parametrize("cut", range(0, 30, 3))
def test_truncated_extended_reports_do_not_raise(make_capture, cut):
    data = adv_data((0x09, b"Remote"), (0x19, bytes([0x80, 0x01])))
    full = extended_report(data)
    shortened = (full[0], full[1][:-cut] if cut else full[1])
    liar = extended_report(data, announced=60)
    capture = load(make_capture, [shortened, liar])
    for i in range(len(capture)):
        capture.decode(i)
        capture.info(i)


def test_eir_device_id_and_le_ad_type_0x10(make_capture):
    eir = adv_data((0x09, b"Speaker"), (0x10, struct.pack("<HHHH", 1, 0x057A, 0x00B8, 0x0110)))
    body = bytes([1]) + bytes.fromhex("AABBCCDDEEFF") + bytes([1, 0, 0x04, 0x05, 0x00, 0, 0, 0xC0]) + eir
    capture = load(make_capture, [event(0x2F, body), legacy_report(
        adv_data((0x10, bytes(range(8)))), peer="665544332211")])
    tracker = capture.analysis.tracker
    found = by_name(tracker.devices["FF:EE:DD:CC:BB:AA"].identity.facts)
    assert found["vendor ID"].value == "0x057A" and found["vendor ID"].source == "EIR Device ID"
    assert found["product version"].value == "1.1.0 (0x0110)" and found["vendor ID"].basis == ""
    assert tracker.devices["FF:EE:DD:CC:BB:AA"].identity.summary()[3] == "EIR, pkt 1"
    assert "Device ID" in [f.name for f in flatten(capture.decode(0).fields)]
    # in LE advertising the same AD type is the Security Manager TK value
    assert not tracker.devices["11:22:33:44:55:66"].identity.facts
    assert "AD Type 0x10" in [f.name for f in flatten(capture.decode(1).fields)]


def test_packet_decoding_and_information_column(make_capture):
    capture = load(make_capture, [connected(), *read(0x000B, pnp())])
    assert capture.info(2).endswith("PnP ID (inferred): vendor 0x057A, product 0x00C8, version 3.0.4")
    decoded = capture.decode(2)
    group = next(f for f in flatten(decoded.fields) if f.name.startswith("PnP ID"))
    assert group.name == "PnP ID (inferred)"
    assert [(c.name, c.offset, c.length) for c in group.children] == [
        ("Vendor ID Source", 10, 1), ("Vendor ID", 11, 2), ("Product ID", 13, 2),
        ("Product Version", 15, 2)]
    data = capture.data(2)
    assert data[11:13] == bytes.fromhex("7a05")


def test_filter_by_vendor_and_product(make_capture):
    items = [connected(), *characteristic(0x2A50, 0x000B, 0x000C), *read(0x000C, pnp()),
             connected(handle=0x41, peer="AABBCCDDEEFF"),
             att(IN, "1b0b00aa", handle=0x41)]
    capture = load(make_capture, items)
    context = Context(capture)

    def count(text):
        return int(compile_filter(text)(context).sum())

    mine = len(capture.analysis.tracker.connections[0].packets)
    assert count("device.vendor_id == 0x057A") == mine > 0
    assert count("device.product_id == 0x00C8") == mine
    assert count("device.product_id == 0x00B8") == 0
    assert count("device.vendor_id != 0x057A") == 0  # the other peer has no identity


def test_exports_carry_identity_with_sources(make_capture, tmp_path):
    import json

    from btsnoop_analyzer.exporters import html_report, identity_export
    discovery = [*characteristic(0x2A50, 0x000B, 0x000C), *characteristic(0x2A25, 0x000D, 0x000E)]
    name = event(0x07, bytes([0]) + bytes.fromhex("665544332211") + b"=Unit\0")
    items = [connected(), name, *discovery, *read(0x000C, pnp()), *read(0x000E, b"SN-1234")]
    capture = load(make_capture, items)
    identity_export.export_json(capture, tmp_path / "i.json")
    rows = json.loads((tmp_path / "i.json").read_text())
    vendor = next(r for r in rows if r["field"] == "vendor ID")
    assert (vendor["value"], vendor["source"], vendor["basis"], vendor["state"]) == (
        "0x057A", "GATT 0x2A50", "confirmed", "newest")
    assert vendor["packet"] == 8 and vendor["handle"] == "0x000C"
    identity_export.export_csv(capture, tmp_path / "i.csv")
    text = (tmp_path / "i.csv").read_text()
    assert "SN-1234" in text and "'=Unit" in text  # a name that starts with "=" is defused
    html_report.export_report(capture, detect(capture), tmp_path / "r.html")
    page = (tmp_path / "r.html").read_text()
    assert "Device identity" in page and "GATT 0x2A50" in page and "0x057A" in page
    # the issue exports never carry a serial number, even when it changed
    changed = [connected(), ENCRYPTED, *characteristic(0x2A25, 0x000D, 0x000E),
               *read(0x000E, b"SN-AAAA"), disconnected(), connected(), *read(0x000E, b"SN-BBBB")]
    issues = detect(load(make_capture, changed))
    finding = next(i for i in issues if i.title == "Device identity changed")
    assert not any("SN-" in line for line in finding.evidence)
