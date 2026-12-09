"""Packets tab: packet list, protocol tree and hex dump."""
import numpy as np
from PySide6.QtCore import QItemSelectionModel, Qt
from PySide6.QtWidgets import (QAbstractItemView, QHBoxLayout, QLabel, QPushButton, QSplitter,
                               QTreeWidget, QTreeWidgetItem, QTreeWidgetItemIterator,
                               QVBoxLayout, QWidget)

from ..filters import search
from ..filters.engine import Context, FilterError, compile_filter
from ..filters.search import matcher
from .common import Progress, Table, mono_font
from .filter_bar import FilterBar
from .hex_viewer import HexViewer
from .packet_table import PACKET_COLUMNS, PacketTableModel

OFFSET_ROLE = Qt.ItemDataRole.UserRole


class PacketDetail(QSplitter):
    """Decoded fields above a hex dump, for one packet; shared by the Packets and Tree tabs."""

    def __init__(self, parent=None):
        super().__init__(Qt.Orientation.Vertical, parent)
        self.capture = None
        self.fields = QTreeWidget()
        self.fields.setFont(mono_font())
        self.fields.setHeaderLabels(["Field", "Value", "Raw", "Offset", "Length", "Description"])
        self.fields.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        for column, width in enumerate((260, 340, 220, 60, 60)):
            self.fields.setColumnWidth(column, width)
        self.hex = HexViewer()
        self.addWidget(self.fields)
        self.addWidget(self.hex)
        self.setSizes([250, 160])
        self._buffers, self._shown = {False: b"", True: b""}, False
        self.fields.currentItemChanged.connect(self._highlight)
        self.hex.byte_clicked.connect(self._select_field_at)

    def clear(self):
        self.fields.clear()
        self.hex.set_data(b"")

    def show_packet(self, capture, packet):
        self.capture = capture
        data = capture.data(packet)
        decoded = capture.decode(packet)
        self.fields.clear()
        self.hex.set_data(data)
        self._buffers = {False: data, True: decoded.reassembled}
        self._shown = False
        for field in decoded.fields:
            self._add(self.fields.invisibleRootItem(), field)
        errors = decoded.errors + [
            e.message for e in capture.reader.errors if e.record == packet + 1]
        for message in errors:
            self.fields.addTopLevelItem(QTreeWidgetItem(["Decode error", message]))
        self.fields.expandAll()

    def select(self, name):
        """Select the first field with this name, which also highlights its bytes."""
        iterator = QTreeWidgetItemIterator(self.fields)
        while item := iterator.value():
            if item.text(0) == name:
                self.fields.setCurrentItem(item)
                return True
            iterator += 1
        return False

    def _add(self, parent, field):
        raw = self._buffers[field.reassembled][field.offset:field.offset + field.length]
        shown = raw[:24].hex(" ") + (" …" if len(raw) > 24 else "")
        item = QTreeWidgetItem(parent, [field.name, field.value, shown, str(field.offset),
                                        str(field.length), field.description])
        item.setData(0, OFFSET_ROLE, (field.offset, field.length, field.reassembled))
        for child in field.children:
            self._add(item, child)

    def _highlight(self, item, _=None):
        span = item.data(0, OFFSET_ROLE) if item else None
        if span:
            offset, length, reassembled = span
            if reassembled != self._shown:  # switch between record and rebuilt PDU
                self._shown = reassembled
                self.hex.set_data(self._buffers[reassembled])
            self.hex.highlight(offset, length)

    def _select_field_at(self, offset):
        """Select the narrowest field covering a byte clicked in the hex dump."""
        best, best_length = None, None
        iterator = QTreeWidgetItemIterator(self.fields)
        while item := iterator.value():
            span = item.data(0, OFFSET_ROLE)
            if span and span[2] == self._shown and span[0] <= offset < span[0] + span[1]:
                if best is None or span[1] <= best_length:
                    best, best_length = item, span[1]
            iterator += 1
        if best:
            self.fields.setCurrentItem(best)


class PacketView(QWidget):
    def __init__(self, options, parent=None):
        super().__init__(parent)
        self.capture = None
        self.model = PacketTableModel(options, self)
        self.table = Table()
        self.table.setModel(self.model)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.detail = PacketDetail()
        self.fields, self.hex = self.detail.fields, self.detail.hex
        splitter = QSplitter(Qt.Orientation.Vertical)
        for widget in (self.table, self.detail):
            splitter.addWidget(widget)
        splitter.setSizes([420, 410])
        self.banner = QWidget()
        row = QHBoxLayout(self.banner)
        row.setContentsMargins(4, 2, 4, 2)
        self.subset = QLabel()
        show_all = QPushButton("Show all packets")
        show_all.clicked.connect(self.show_all)
        row.addWidget(self.subset, 1)
        row.addWidget(show_all)
        self.banner.hide()
        self.filter_bar = FilterBar()
        self.filter_bar.applied.connect(self.apply_filter)
        self.filter_bar.find.connect(self.find)
        self._base = range(0)
        self._context = None
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(self.filter_bar)
        layout.addWidget(self.banner)
        layout.addWidget(splitter, 1)
        self.table.selectionModel().currentRowChanged.connect(
            lambda current, _: self._show(current.row()))

    def set_capture(self, capture):
        self.capture = capture
        self._context = Context(capture)
        self._base = range(len(capture))
        self.banner.hide()
        self.filter_bar.reset()
        self._list(self._base, 0)
        self.table.set_columns(PACKET_COLUMNS)

    def listed_packets(self):
        return [self.model.packet(r) for r in range(self.model.rowCount())]

    def selected_packets(self):
        rows = self.table.selectionModel().selectedRows()
        return sorted(self.model.packet(index.row()) for index in rows)

    def _current_packet(self):
        index = self.table.currentIndex()
        return self.model.packet(index.row()) if index.isValid() else None

    def show_all(self):
        """Drop the subset chosen in another view; the filter stays."""
        self.banner.hide()
        self._base = range(len(self.capture))
        self.apply_filter(self.filter_bar.text())

    def show_subset(self, packets, description):
        self.subset.setText(f"Showing {len(packets)} packets: {description}")
        self.banner.show()
        self._base = packets
        self.filter_bar.reset()
        self._list(packets, packets[0] if len(packets) else None)

    def apply_filter(self, text) -> bool:
        if self.capture is None:
            return False
        selected = self._current_packet()
        progress = Progress(self, "Filtering…")

        def tick(done, total):
            if not progress(done, total):
                raise FilterError("Filtering cancelled")

        self._context.tick = tick
        try:
            packets = self._base
            if text.strip():
                mask = compile_filter(text)(self._context)
                base = np.asarray(self._base, dtype=np.int64)
                packets = base[mask[base]].tolist() if len(base) else []
        except FilterError as exc:
            self.filter_bar.report(str(exc), error=True)
            return False
        finally:
            progress.close()
        self._list(packets, selected)
        self.filter_bar.report(f"{len(packets)} of {len(self._base)} packets" if text.strip()
                               else "")
        return True

    def find(self, text, step):
        if not text or not self.model.rowCount():
            return
        try:
            match = matcher(self.capture, text)
        except ValueError:
            self.filter_bar.report("hex: needs pairs of hex digits", error=True)
            return
        index = self.table.currentIndex()
        start = index.row() if index.isValid() else (-1 if step > 0 else 0)
        row = search.find(self._shown_packets, start, step, match)
        if row < 0:
            self.filter_bar.report(f"'{text}' not found", error=True)
        else:
            self.filter_bar.report(f"found in packet {self.model.packet(row) + 1}")
            self.goto(self.model.packet(row))

    def _list(self, packets, selected):
        self._shown_packets = packets
        self.model.set_packets(self.capture, packets, PACKET_COLUMNS)
        self.detail.clear()
        if len(packets):
            self.goto(selected if selected is not None and self.model.row_of(selected) >= 0
                      else packets[0])

    def goto(self, packet: int):
        row = self.model.row_of(packet)
        if row < 0 and len(self._shown_packets) < len(self.capture):
            # outside the current subset or filter: show everything again
            self.banner.hide()
            self.filter_bar.reset()
            self._base = self._shown_packets = range(len(self.capture))
            self.model.set_packets(self.capture, self._base, PACKET_COLUMNS)
            row = self.model.row_of(packet)
        if row < 0:
            return
        index = self.model.index(row, 0)
        self.table.selectionModel().setCurrentIndex(
            index, QItemSelectionModel.SelectionFlag.ClearAndSelect
            | QItemSelectionModel.SelectionFlag.Rows)
        self.table.scrollTo(index, QAbstractItemView.ScrollHint.PositionAtCenter)

    def _show(self, row):
        if row >= 0 and self.capture is not None:
            self.detail.show_packet(self.capture, self.model.packet(row))

    def _select_field_at(self, offset):
        self.detail._select_field_at(offset)
