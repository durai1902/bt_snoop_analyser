import os

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PySide6")

from PySide6.QtCore import QSettings, Qt  # noqa: E402
from PySide6.QtWidgets import QApplication, QTreeWidgetItemIterator  # noqa: E402

from btsnoop_analyzer.gui.main_window import MainWindow  # noqa: E402


def test_load_browse_and_navigate(sample, tmp_path):
    # keep filter history out of the user's real settings
    QSettings.setDefaultFormat(QSettings.Format.IniFormat)
    for fmt in (QSettings.Format.NativeFormat, QSettings.Format.IniFormat):
        QSettings.setPath(fmt, QSettings.Scope.UserScope, str(tmp_path))
    app = QApplication.instance() or QApplication([])
    window = MainWindow()
    window.open_file(str(sample))
    for _ in range(1000):
        app.processEvents()
        if window.capture and not window._thread:
            break
        QApplication.instance().thread().msleep(10)
    assert window.capture

    iterator = QTreeWidgetItemIterator(window.tree.tree)
    visited = 0
    while item := iterator.value():
        window.tree.tree.setCurrentItem(item)
        visited += 1
        iterator += 1
    assert visited > 20

    model = window.tree.model
    window.tree.tree.setCurrentItem(window.tree.tree.findItems(
        "HCI Commands", Qt.MatchFlag.MatchStartsWith | Qt.MatchFlag.MatchRecursive)[0])
    for column in range(model.columnCount()):
        model.sort(column)
    model.set_filter("encryption")
    assert model.rowCount() == 1
    window.show_packet(model.packet(0))
    assert window.tabs.currentWidget() is window.packets
    assert window.packets.fields.topLevelItemCount() == 2
    window.show_packet(171)  # ATT indication: HCI type, ACL, L2CAP, ATT
    assert window.packets.fields.topLevelItemCount() == 4
    rows = window.tree.rows_model
    window.tree.tree.setCurrentItem(window.tree.tree.findItems(
        "Transactions", Qt.MatchFlag.MatchStartsWith | Qt.MatchFlag.MatchRecursive)[0])
    for column in range(rows.columnCount()):
        rows.sort(column)
    assert rows.rowCount() > 40
    window.show_packet(model.packet(0))
    window.packets._select_field_at(1)
    assert window.packets.fields.currentItem().text(0) == "Opcode"
    window.show()
    window.tabs.setCurrentWidget(window.bitrate)
    for n in range(window.bitrate.interval.count()):
        window.bitrate.interval.setCurrentIndex(n)
    for n in range(window.bitrate.unit.count()):
        window.bitrate.unit.setCurrentIndex(n)
    window.bitrate.select.setChecked(True)
    window.bitrate.region.setRegion((33.0, 39.0))
    window.bitrate.button.click()
    assert window.tabs.currentWidget() is window.packets
    assert 0 < window.packets.model.rowCount() < len(window.capture)
    window.show_packet(0)  # outside the subset: falls back to the full list
    assert window.packets.model.rowCount() == len(window.capture)

    window.tabs.setCurrentWidget(window.bars)
    app.processEvents()
    for n in range(window.bars.chart.count()):
        window.bars.chart.setCurrentIndex(n)
        window.bars.log.setChecked(bool(n % 2))
        assert window.bars.groups
    window.bars.activate(window.bars.groups[0])
    assert not window.packets.banner.isHidden()

    window.tabs.setCurrentWidget(window.grid)
    app.processEvents()
    for n in range(window.grid.grid.count()):
        window.grid.grid.setCurrentIndex(n)
        assert window.grid.model.rowCount()
        window.grid.model.sort(1)
        window.grid._activate(window.grid.model.index(0, 0))
        window.tabs.setCurrentWidget(window.grid)
    window.show_issues()
    assert window.tabs.currentWidget() is window.tree
    assert window.tree.rows_model.rowCount() == 6

    bar, view = window.packets.filter_bar, window.packets
    view.show_all()
    bar.expression.setCurrentText("att.opcode == 0x12")
    bar.apply()
    assert view.model.rowCount() == 37 and bar.text() == "att.opcode == 0x12"
    bar.expression.setCurrentText("att.opcode ==")
    bar.apply()
    assert view.model.rowCount() == 37 and bar.text() == "att.opcode == 0x12"
    bar.needle.setText("handle 0x0036")
    bar.search(1)
    assert "0x0036" in window.capture.info(view._current_packet())
    window.show_packet(0)  # filtered out: the filter is dropped
    assert view.model.rowCount() == len(window.capture) and bar.text() == ""
    bar.expression.setCurrentText("smp")
    bar.apply()
    assert view.model.rowCount() == 0
    bar.clear()
    assert view.model.rowCount() == len(window.capture)
    from btsnoop_analyzer.gui import export_dialog
    view.table.selectAll()
    assert len(view.selected_packets()) == len(window.capture)
    dialog = export_dialog.ExportDialog(window, 10, 5, 2)
    for what, formats in export_dialog.FORMATS.items():
        dialog.what.setCurrentText(what)
        for fmt in formats:
            out = tmp_path / f"{what}.{fmt}"
            export_dialog.write(window.capture, what, fmt, out, [0, 1])
            assert out.stat().st_size
    window.close()
