"""Tree tab: DVB Inspector style hierarchy on the left, context details on the right."""
from datetime import datetime

import numpy as np
from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QPalette
from PySide6.QtWidgets import (QHeaderView, QLineEdit, QPlainTextEdit, QSplitter,
                               QStackedWidget, QStyle, QStyleFactory, QTreeWidget,
                               QTreeWidgetItem, QVBoxLayout, QWidget)

from ..core.reader import DATALINK_NAMES
from ..core.timestamps import format_timestamp
from ..decoders import hci
from ..decoders.hci_names import event_name, opcode_name
from . import packet_table as pt
from . import issue_nodes, protocol_nodes, statistics_nodes
from .audio_panel import AudioPanel
from .common import Table, mono_font
from .frames_panel import FramesPanel
from .identity_panel import IdentityPanel
from .content import AudioSessions, FactDetail, Frames, Listing, Packets, Rows, number as _number, pairs as _pairs
from .rows_model import RowsModel

NODE_ROLE = Qt.ItemDataRole.UserRole


class TreeTab(QSplitter):
    packet_activated = Signal(int)
    node_selected = Signal(str)

    def __init__(self, options, parent=None):
        super().__init__(Qt.Orientation.Horizontal, parent)
        self.options = options
        self.capture = None
        self.tree = QTreeWidget()
        self.tree.setHeaderHidden(True)
        # The Windows style draws the connector lines of the reference UI
        self._style = QStyleFactory.create("Windows")
        if self._style:
            self.tree.setStyle(self._style)
        self.tree.header().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.tree.header().setStretchLastSection(False)

        self.text = QPlainTextEdit()
        self.text.setReadOnly(True)
        self.text.setFont(mono_font())
        self.text.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Filter rows (press Enter)")
        self.search.setClearButtonEnabled(True)
        self.model = pt.PacketTableModel(options, self)
        self.table = Table()
        self.table.setModel(self.model)
        self.table.setSortingEnabled(True)
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(self.search)
        layout.addWidget(self.table)
        self.details = QStackedWidget()
        self.details.addWidget(self.text)
        self.details.addWidget(page)
        self.rows = Table()
        self.rows_model = RowsModel(self)
        self.rows.setModel(self.rows_model)
        self.rows.setSortingEnabled(True)
        self.rows.horizontalHeader().setStretchLastSection(False)
        self.details.addWidget(self.rows)
        self.audio = AudioPanel()
        self.audio.packet_activated.connect(self.packet_activated)
        self.details.addWidget(self.audio)
        self.frames = FramesPanel()
        self.frames.packet_activated.connect(self.packet_activated)
        self.details.addWidget(self.frames)
        self.identity = IdentityPanel()
        self.details.addWidget(self.identity)

        self.addWidget(self.tree)
        self.addWidget(self.details)
        self.setSizes([520, 700])
        self.tree.currentItemChanged.connect(self._select)
        self.search.returnPressed.connect(lambda: self.model.set_filter(self.search.text()))
        self.search.textChanged.connect(lambda t: t or self.model.set_filter(""))
        self.table.doubleClicked.connect(
            lambda index: self.packet_activated.emit(self.model.packet(index.row())))
        self.rows.doubleClicked.connect(self._activate_row)
        self.tree.itemDoubleClicked.connect(self._activate_item)

    def _node(self, parent, label, content=None, folder=True, muted=False, tooltip=""):
        """muted: a value that is inferred or carried over, shown in the secondary style."""
        item = QTreeWidgetItem(parent, [label])
        icon = QStyle.StandardPixmap.SP_DirIcon if folder else QStyle.StandardPixmap.SP_FileIcon
        item.setIcon(0, self.style().standardIcon(icon))
        item.setData(0, NODE_ROLE, content)
        if muted:
            font = item.font(0)
            font.setItalic(True)
            item.setFont(0, font)
            item.setForeground(0, self.palette().color(QPalette.ColorRole.PlaceholderText))
        if tooltip:
            item.setToolTip(0, tooltip)
        return item

    def _leaves(self, parent, rows):
        for name, value in rows:
            text = f"{name}: {value}"
            self._node(parent, text, Listing([text]), folder=False)

    def set_capture(self, capture, statistics, issues):
        if capture is not self.capture:
            self.audio.release()
        self.capture, self.statistics, self.issues = capture, statistics, issues
        self.tree.clear()
        information = self._information()
        everything = Listing(_pairs(sum(information.values(), [])))
        root = self._node(self.tree.invisibleRootItem(),
                          f"Bluetooth Snoop Capture {capture.reader.path.name}", everything)
        info = self._node(root, "Capture Information", everything)
        for title, rows in information.items():
            self._leaves(self._node(info, title, Listing(_pairs(rows))), rows)
        errors = capture.reader.errors
        if errors:
            self._node(info, f"Record Errors ({len(errors)})", Listing(
                [f"record {e.record} at offset {_number(e.offset)}: {e.message}" for e in errors]))
        self._hci(self._node(root, "HCI", Packets(range(len(capture)), pt.PACKET_COLUMNS)))
        protocol_nodes.build(self, root)
        statistics_nodes.build(self, root)
        self.issue_root = issue_nodes.build(self, root)
        root.setExpanded(True)
        info.setExpanded(True)
        self.tree.setCurrentItem(root)

    def _information(self):
        c, r = self.capture, self.capture.reader
        local = self.options.local_time
        valid = c.valid_range()
        first = format_timestamp(r.timestamps[valid[0]], local) if valid else "-"
        last = format_timestamp(r.timestamps[valid[1]], local) if valid else "-"
        received = int((np.asarray(r.flags, dtype=np.int64) & 1).sum())
        directions = {"received": received, "sent": len(c) - received}
        return {
            "File Information": [
                ("file", str(r.path.resolve())),
                ("size", _number(r.size)),
                ("modified", datetime.fromtimestamp(r.path.stat().st_mtime).strftime(
                    "%Y-%m-%d %H:%M:%S"))],
            "BTSnoop Header": [
                ("identification", "btsnoop\\0"),
                ("version", _number(r.version)),
                ("datalink", f"{_number(r.datalink)} => {DATALINK_NAMES[r.datalink]}")],
            "Capture Statistics": [
                ("records", _number(len(c))),
                ("record errors", _number(len(r.errors))),
                ("cumulative drops", _number(max(r.drops, default=0))),
                ("host to controller", _number(directions["sent"])),
                ("controller to host", _number(directions["received"])),
                ("captured HCI bytes", _number(sum(r.lengths))),
                *[(f"{hci.type_name(t)} packets", _number(n))
                  for t, n in sorted(c.type_counts.items())]],
            "Time Information": [
                ("time zone", "local" if local else "UTC"),
                ("first record", first),
                ("last record", last),
                ("duration (secs)", f"{c.duration:.6f}"),
                ("invalid timestamps", len(c.timeline.invalid)),
                ("clock changes skipped", len(c.timeline.jumps))],
        }

    def _hci(self, parent):
        c = self.capture
        groups = ((hci.COMMAND, "HCI Commands", pt.COMMAND_COLUMNS, "opcode", opcode_name),
                  (hci.EVENT, "HCI Events", pt.EVENT_COLUMNS, "event", event_name))
        for ptype, title, columns, label, name in groups:
            if ptype not in c.by_type:
                continue
            node = self._node(parent, f"{title} ({len(c.by_type[ptype])})",
                              Packets(c.by_type[ptype], columns))
            for (kind, code), packets in sorted(c.by_code.items()):
                if kind != ptype:
                    continue
                value = (f"0x3E subevent 0x{code & 0xFF:02X}" if ptype == hci.EVENT and code > 0xFF
                         else f"0x{code:0{4 if ptype == hci.COMMAND else 2}X}")
                self._node(node, f"{label}: {value} => {name(code)} ({len(packets)})",
                           Packets(packets, columns), folder=False)
        for ptype, title in ((hci.ACL, "ACL Data"), (hci.SCO, "SCO Data"), (hci.ISO, "ISO Data")):
            if ptype not in c.by_type:
                continue
            node = self._node(parent, f"{title} ({len(c.by_type[ptype])})",
                              Packets(c.by_type[ptype], pt.DATA_COLUMNS))
            for handle, packets in sorted(c.by_handle.items()):
                matching = [i for i in packets if c.types[i] == ptype]
                if matching:
                    self._node(node, f"handle: 0x{handle:04X} ({handle}) ({len(matching)})",
                               Packets(matching, pt.DATA_COLUMNS), folder=False)
        unknown = [i for t, packets in c.by_type.items() if t not in hci.TYPE_NAMES
                   for i in packets]
        if unknown:
            self._node(parent, f"Unknown Packet Types ({len(unknown)})",
                       Packets(sorted(unknown), pt.PACKET_COLUMNS), folder=False)

    def _select(self, item, _=None):
        if item is None:
            return
        content = item.data(0, NODE_ROLE)
        if not isinstance(content, AudioSessions):
            self.audio.player.stop()
        path, node = [], item
        while node:
            path.append(node.text(0))
            node = node.parent()
        status = " / ".join(reversed(path))
        if isinstance(content, Packets):
            self.search.clear()
            self.table.horizontalHeader().setSortIndicator(-1, Qt.SortOrder.AscendingOrder)
            self.model.set_packets(self.capture, content.packets, content.columns)
            self.table.set_columns(content.columns)
            self.details.setCurrentIndex(1)
            status += f"    {len(content.packets)} packets (double-click to inspect)"
        elif isinstance(content, Rows):
            self.rows.horizontalHeader().setSortIndicator(-1, Qt.SortOrder.AscendingOrder)
            self.rows_model.set_rows(content)
            self.rows.resizeColumnsToContents()
            self.details.setCurrentIndex(2)
            status += f"    {len(content.rows)} rows"
        elif isinstance(content, AudioSessions):
            self.audio.set_content(self.capture, content.connection)
            self.details.setCurrentWidget(self.audio)
            status += "    select a session to play or save it"
        elif isinstance(content, Frames):
            self.frames.set_content(self.capture, content.connection, content.session)
            self.details.setCurrentWidget(self.frames)
            basis = self.capture.analysis.voice_basis(content.connection)
            status += f"    {self.frames.model.rowCount()} frames ({basis})"
        elif isinstance(content, FactDetail):
            self.identity.set_fact(self.capture, content)
            self.details.setCurrentWidget(self.identity)
            status += "    double-click to open the packet"
        else:
            self.text.setPlainText("\n".join(content.lines) if content else "")
            self.details.setCurrentIndex(0)
        self.node_selected.emit(status)

    def _activate_item(self, item, _=None):
        content = item.data(0, NODE_ROLE)
        if isinstance(content, FactDetail):
            self.packet_activated.emit(content.fact.packet)

    def _activate_row(self, index):
        packet = self.rows_model.packet(index.row())
        if packet is not None:
            self.packet_activated.emit(packet)
