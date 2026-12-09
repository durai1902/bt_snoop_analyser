"""The Devices branch of the tree shows identity values with their sources."""
import os
import re

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PySide6")

from conftest import build  # noqa: E402
from PySide6.QtCore import Qt  # noqa: E402
from PySide6.QtWidgets import QApplication, QTreeWidgetItemIterator  # noqa: E402
from traffic import (adv_data, characteristic, connected, event, extended_report, pnp,  # noqa: E402
                     read, records)

from btsnoop_analyzer.gui.main_window import MainWindow  # noqa: E402


def open_capture(tmp_path, items):
    app = QApplication.instance() or QApplication([])
    path = tmp_path / "identity.bin"
    path.write_bytes(build(records(items)))
    window = MainWindow()
    window.open_file(str(path))
    for _ in range(1000):
        app.processEvents()
        if window.capture is not None and window._thread is None:
            return window
        app.thread().msleep(10)
    raise AssertionError("capture did not load")


def items_of(window, prefix):
    found, iterator = [], QTreeWidgetItemIterator(window.tree.tree)
    while item := iterator.value():
        if item.text(0).startswith(prefix):
            found.append(item)
        iterator += 1
    return found


def children(item):
    return [item.child(n) for n in range(item.childCount())]


def scenario(discovered):
    remote = event(0x0C, bytes([0, 0x40, 0x00, 12, 0x11, 0x02, 0x03, 0x41]))
    return [connected(), *(characteristic(0x2A50, 0x000B, 0x000C) if discovered else []),
            *read(0x000C if discovered else 0x000B, pnp()), remote,
            extended_report(adv_data((0x19, bytes([0x80, 0x01]))))]


def test_pnp_id_branch(tmp_path):
    window = open_capture(tmp_path, scenario(discovered=True))
    group, = items_of(window, "PnP ID")
    leaves = children(group)
    assert [leaf.text(0).split(":")[0] for leaf in leaves] == [
        "vendor ID source", "vendor ID", "product ID", "product version"]
    for leaf in leaves:
        assert re.search(r"\[GATT 0x2A50 · confirmed · handle 0x000C · packet \d+\]$",
                         leaf.text(0)), leaf.text(0)
    assert not leaves[0].font(0).italic()
    # a group table with the history columns
    window.tree.tree.setCurrentItem(group)
    assert window.tree.rows_model.headers == ("Field", "Value", "Raw", "Source", "Basis", "Packet")
    assert window.tree.rows_model.rowCount() == 4
    # a leaf shows its packet in the same right panel, without leaving the Tree tab
    tabs = window.tabs.currentIndex()
    window.tree.tree.setCurrentItem(leaves[1])
    panel = window.tree.identity
    assert window.tree.details.currentWidget() is panel and window.tabs.currentIndex() == tabs
    assert "0x057A" in panel.text.toPlainText() and "GATT 0x2A50" in panel.text.toPlainText()
    assert panel.detail.fields.currentItem().text(0) == "Vendor ID"
    jumped = []
    window.tree.packet_activated.connect(jumped.append)
    window.tree._activate_item(leaves[1])
    assert jumped == [leaves[1].data(0, Qt.ItemDataRole.UserRole).fact.packet]
    # other groups
    names = [i.text(0) for i in items_of(window, "Controller Version")
             + items_of(window, "Advertising")]
    assert names == ["Controller Version", "Advertising"]
    version = children(items_of(window, "Controller Version")[0])
    assert version[0].text(0).startswith("LMP version: 12 (Bluetooth 5.3)")
    assert all("packet" in leaf.text(0) for leaf in version)
    assert "appearance: 0x0180 (Remote Control)" in children(items_of(window, "Advertising")[0])[0].text(0)


def test_inferred_value_is_marked(tmp_path):
    window = open_capture(tmp_path, scenario(discovered=False))
    group, = items_of(window, "PnP ID")
    assert "inferred" in group.text(0) and group.font(0).italic()
    for leaf in children(group):
        assert leaf.font(0).italic() and "inferred" in leaf.text(0)
        assert "not discovered" in leaf.toolTip(0)
    assert not children(items_of(window, "Controller Version")[0])[0].font(0).italic()


def test_devices_table_columns(tmp_path):
    window = open_capture(tmp_path, scenario(discovered=False))
    devices, = [i for i in items_of(window, "Devices")]
    window.tree.tree.setCurrentItem(devices)
    model = window.tree.rows_model
    assert list(model.headers[-4:]) == ["Vendor ID", "Product ID", "Version", "PnP Source"]
    row = [model.data(model.index(0, c)) for c in range(model.columnCount())]
    assert row[-4:] == ["0x057A", "0x00C8", "3.0.4", "inferred, pkt 3"]


def test_changed_and_carried_over_values(tmp_path):
    from traffic import disconnected
    encrypted = event(0x08, bytes.fromhex("00400001"))
    items = [connected(), encrypted, *characteristic(0x2A50, 0x000B, 0x000C),
             *read(0x000C, pnp()), disconnected(), connected(),
             *read(0x000C, pnp(version=0x0305))]
    window = open_capture(tmp_path, items)
    group, = items_of(window, "PnP ID")
    leaf = next(c for c in children(group) if c.text(0).startswith("product version"))
    assert "3.0.5 (0x0305) (changed, 2 values)" in leaf.text(0)
    assert re.search(r"\[GATT 0x2A50 · carried over · handle 0x000C · packet \d+\]$", leaf.text(0))
    assert leaf.font(0).italic() and "earlier connection" in leaf.toolTip(0)
    unchanged = next(c for c in children(group) if c.text(0).startswith("vendor ID:"))
    assert "changed" not in unchanged.text(0) and not unchanged.font(0).italic()
    window.tree.tree.setCurrentItem(group)
    model = window.tree.rows_model
    cells = [[model.data(model.index(r, c)) for c in range(model.columnCount())]
             for r in range(model.rowCount())]
    assert len(cells) == 5  # four fields, and the earlier product version
    versions = [row for row in cells if row[0] == "product version"]
    assert [row[1] for row in versions] == ["3.0.4 (0x0304) (earlier)", "3.0.5 (0x0305)"]
    assert [row[4] for row in versions] == ["confirmed", "carried over"]


def test_tag_without_handle_or_basis(tmp_path):
    window = open_capture(tmp_path, scenario(discovered=True))
    for leaf in children(items_of(window, "Controller Version")[0]):
        assert re.search(r"\[Remote Version · packet \d+\]$", leaf.text(0)), leaf.text(0)
