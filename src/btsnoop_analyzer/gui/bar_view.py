"""Bar View: one distribution at a time as horizontal bars (single series, one hue)."""
import math

import pyqtgraph as pg
from PySide6.QtCore import Signal
from PySide6.QtWidgets import (QCheckBox, QComboBox, QHBoxLayout, QLabel, QVBoxLayout,
                               QWidget)

from ..analysis.statistics import DISTRIBUTIONS
from .charts import BLUE, INK, plot_widget


class BarView(QWidget):
    show_packets = Signal(object, str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.statistics = None
        self.groups = []
        controls = QHBoxLayout()
        self.chart = QComboBox()
        self.chart.addItems(list(DISTRIBUTIONS))
        self.log = QCheckBox("Logarithmic scale")
        self.readout = QLabel("Click a bar to list its packets")
        controls.addWidget(QLabel("Distribution"))
        controls.addWidget(self.chart)
        controls.addWidget(self.log)
        controls.addStretch()
        controls.addWidget(self.readout)
        self.plot = plot_widget()
        self.plot.setMouseEnabled(x=False, y=False)
        self.plot.getViewBox().invertY(True)
        self.plot.getAxis("left").setWidth(280)
        self.plot.showGrid(x=True, alpha=0.15)
        layout = QVBoxLayout(self)
        layout.addLayout(controls)
        layout.addWidget(self.plot, 1)
        self.chart.currentIndexChanged.connect(self._draw)
        self.log.toggled.connect(self._draw)
        self.plot.scene().sigMouseClicked.connect(self._click)
        self.plot.scene().sigMouseMoved.connect(self._hover)

    def set_capture(self, statistics):
        self.statistics = statistics
        self._draw()

    def _width(self, count):
        # Offset by one decade so that a count of 1 still has a visible bar
        return math.log10(count) + 1 if self.log.isChecked() else count

    def _draw(self):
        if not self.statistics or not self.isVisibleTo(self.parentWidget()):
            return
        method, _ = DISTRIBUTIONS[self.chart.currentText()]
        self.groups = sorted((g for g in getattr(self.statistics, method)() if len(g.packets)),
                             key=lambda g: -len(g.packets))
        self.plot.clear()
        counts = [len(g.packets) for g in self.groups]
        total, widest = sum(counts), max((self._width(c) for c in counts), default=1)
        axis, bottom = self.plot.getAxis("left"), self.plot.getAxis("bottom")
        axis.setTicks([[(n, g.label) for n, g in enumerate(self.groups)]])
        if self.log.isChecked():
            top = math.ceil(math.log10(max(counts, default=1)))
            bottom.setTicks([[(e + 1, f"{10 ** e:g}") for e in range(top + 1)]])
            self.plot.setLabel("bottom", "packets (log scale)")
        else:
            bottom.setTicks(None)
            self.plot.setLabel("bottom", "packets")
        if counts:
            self.plot.addItem(pg.BarGraphItem(
                x0=0, y=list(range(len(counts))), height=0.6,
                width=[self._width(c) for c in counts], brush=BLUE, pen=None))
        for n, count in enumerate(counts):
            share = 100 * count / total
            percent = "<0.1%" if share < 0.1 else f"{share:.1f}%"
            label = pg.TextItem(f"{count}  ({percent})", color=INK,
                                anchor=(0, 0.5))
            label.setPos(self._width(count), n)
            self.plot.addItem(label)
        self.plot.setXRange(0, widest * 1.18, padding=0)
        # Keep bar thickness steady when there are only a few categories
        self.plot.setYRange(-0.6, max(len(counts), 8) - 0.4, padding=0)

    def showEvent(self, event):
        super().showEvent(event)
        self._draw()

    def group_at(self, position):
        box = self.plot.plotItem.vb
        if not box.sceneBoundingRect().contains(position):
            return None
        n = round(box.mapSceneToView(position).y())
        return self.groups[n] if 0 <= n < len(self.groups) else None

    def _hover(self, position):
        group = self.group_at(position)
        self.readout.setText(f"{group.label}: {len(group.packets)} packets" if group
                             else "Click a bar to list its packets")

    def _click(self, event):
        group = self.group_at(event.scenePos())
        if group:
            self.activate(group)

    def activate(self, group):
        self.show_packets.emit([int(i) for i in group.packets],
                               f"{self.chart.currentText()}: {group.label}")
