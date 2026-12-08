"""Grid View: sortable statistical tables."""
from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (QComboBox, QHBoxLayout, QLabel, QPushButton, QVBoxLayout,
                               QWidget)

from ..analysis.statistics import GRIDS
from ..core.timestamps import format_timestamp
from .common import Table
from .rows_model import RowsModel


class GridView(QWidget):
    show_packets = Signal(object, str)

    def __init__(self, options, parent=None):
        super().__init__(parent)
        self.options = options
        self.statistics = None
        self.groups = {}
        controls = QHBoxLayout()
        self.grid = QComboBox()
        self.grid.addItems(list(GRIDS))
        button = QPushButton("Show packets")
        controls.addWidget(QLabel("Table"))
        controls.addWidget(self.grid)
        controls.addWidget(button)
        controls.addStretch()
        controls.addWidget(QLabel("Double-click a row to list its packets"))
        self.model = RowsModel(self)
        self.table = Table()
        self.table.setModel(self.model)
        self.table.setSortingEnabled(True)
        self.table.horizontalHeader().setStretchLastSection(False)
        layout = QVBoxLayout(self)
        layout.addLayout(controls)
        layout.addWidget(self.table, 1)
        self.grid.currentIndexChanged.connect(self.refresh)
        self.table.doubleClicked.connect(self._activate)
        button.clicked.connect(lambda: self._activate(self.table.currentIndex()))

    def set_capture(self, statistics):
        self.statistics = statistics
        self.refresh()

    def refresh(self):
        if not self.statistics or not self.isVisibleTo(self.parentWidget()):
            return
        method, label = GRIDS[self.grid.currentText()]
        groups = getattr(self.statistics, method)()
        self.groups = {g.label: g.packets for g in groups}
        stamps = self.statistics.capture.reader.timestamps
        table = self.statistics.table(
            groups, label, lambda i: format_timestamp(stamps[i], self.options.local_time))
        self.table.horizontalHeader().setSortIndicator(-1, Qt.SortOrder.AscendingOrder)
        self.model.set_rows(table)
        self.table.resizeColumnsToContents()

    def showEvent(self, event):
        super().showEvent(event)
        self.refresh()

    def _activate(self, index):
        if index.isValid():
            label = self.model.data(self.model.index(index.row(), 0))
            self.show_packets.emit([int(i) for i in self.groups[label]],
                                   f"{self.grid.currentText()}: {label}")
