"""BitRate View: traffic rate over time with range selection and an event timeline."""
import numpy as np
import pyqtgraph as pg
from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (QCheckBox, QComboBox, QHBoxLayout, QLabel, QPushButton,
                               QSplitter, QVBoxLayout, QWidget)

from ..profiles import atvv_frames
from .charts import BLUE, INK, ORANGE, TOTAL, plot_widget

INTERVALS = (0.01, 0.1, 0.5, 1.0, 5.0, 10.0, 60.0)
UNITS = ("bytes/s", "bits/s", "packets/s")
# Total is a wide pale underlay, so the In and Out lines stay visible on top of it
SERIES = (("In", BLUE, 2, 2), ("Out", ORANGE, 2, 1), ("Total", TOTAL, 7, 0))


VOICE_LANE = "Voice issues"


def voice_events(capture):
    """(packet, text) for each damaged or late voice frame."""
    found = []
    for *_, report in atvv_frames.reports(capture):
        for frame in report.frames:
            text = frame.problem_text or ("voice stream stall" if frame.stalled else "")
            if text:
                found.append((frame.packets[0], f"{text} (inferred)"))
        found += [(i, f"{text} (inferred)") for i, text in report.sync_mismatches]
    return found


class BitRateView(QWidget):
    show_packets = Signal(object, str)
    packet_activated = Signal(int)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.statistics = None
        self.rates = None
        self.values = {}
        controls = QHBoxLayout()
        self.interval = QComboBox()
        self.interval.addItems([f"{v:g} s" for v in INTERVALS])
        self.interval.setCurrentIndex(INTERVALS.index(1.0))
        self.unit = QComboBox()
        self.unit.addItems(UNITS)
        controls.addWidget(QLabel("Interval"))
        controls.addWidget(self.interval)
        controls.addWidget(QLabel("Unit"))
        controls.addWidget(self.unit)
        self.checks = {}
        for name, color, _, _ in SERIES:
            key = QLabel("——")  # legend key beside the toggle; text stays in ink
            key.setStyleSheet(f"color: {color}; font-weight: bold")
            check = self.checks[name] = QCheckBox(name)
            check.setChecked(True)
            check.toggled.connect(self._draw)
            controls.addWidget(key)
            controls.addWidget(check)
        self.select = QCheckBox("Select range")
        reset = QPushButton("Reset zoom")
        controls.addWidget(self.select)
        controls.addWidget(reset)
        controls.addStretch()

        self.plot = plot_widget()
        self.plot.showGrid(y=True, alpha=0.15)
        self.plot.setMouseEnabled(x=True, y=False)
        self.plot.setLabel("bottom", "seconds from first record")
        self.curves = {}
        for name, color, width, z in SERIES:
            curve = self.curves[name] = self.plot.plot(stepMode="center",
                                                       pen=pg.mkPen(color, width=width))
            curve.setZValue(z)
        self.cursor = pg.InfiniteLine(angle=90, pen=pg.mkPen("#999999"))
        self.cursor.hide()
        self.plot.addItem(self.cursor, ignoreBounds=True)
        self.region = pg.LinearRegionItem(brush=pg.mkBrush(37, 125, 224, 35))
        self.region.hide()
        self.plot.addItem(self.region, ignoreBounds=True)

        self.timeline = plot_widget()
        self.timeline.setMouseEnabled(x=True, y=False)
        self.timeline.setXLink(self.plot)
        self.timeline.showGrid(x=True, y=True, alpha=0.15)
        self.timeline.getAxis("left").setWidth(110)
        self.plot.getAxis("left").setWidth(110)
        self.events = pg.ScatterPlotItem(size=10, symbol="d", brush=pg.mkBrush(BLUE),
                                         pen=pg.mkPen("w"), hoverable=True,
                                         tip=lambda x, y, data: data[1])
        self.events.sigClicked.connect(
            lambda _, points, *__: len(points) and self.packet_activated.emit(points[0].data()[0]))
        self.timeline.addItem(self.events)

        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.addWidget(self.plot)
        splitter.addWidget(self.timeline)
        splitter.setSizes([520, 200])

        footer = QHBoxLayout()
        self.readout = QLabel()
        self.summary = QLabel()
        self.button = QPushButton("Show packets in selection")
        self.button.setEnabled(False)
        footer.addWidget(self.summary)
        footer.addStretch()
        footer.addWidget(self.button)

        layout = QVBoxLayout(self)
        layout.addLayout(controls)
        self.readout.setStyleSheet(f"color: {INK}")
        layout.addWidget(self.readout)
        layout.addWidget(splitter, 1)
        layout.addLayout(footer)

        self.interval.currentIndexChanged.connect(self._compute)
        self.unit.currentIndexChanged.connect(self._draw)
        self.select.toggled.connect(self._toggle_region)
        reset.clicked.connect(self.reset_zoom)
        self.region.sigRegionChanged.connect(self._summarise)
        self.button.clicked.connect(self._emit_selection)
        self.plot.scene().sigMouseMoved.connect(self._hover)

    def set_capture(self, statistics):
        self.statistics = statistics
        self.select.setChecked(False)
        events = statistics.capture.analysis.tracker.events
        categories = list(dict.fromkeys(e.category for e in events))
        points = [(e.packet, e.category, e.text) for e in events]
        voice = voice_events(statistics.capture)
        if voice:
            categories.append(VOICE_LANE)
            points += [(i, VOICE_LANE, text) for i, text in voice]
        self.events.setData([
            {"pos": (statistics.seconds[i], categories.index(category)),
             "data": (i, f"packet {i + 1}: {text}")} for i, category, text in points])
        self.timeline.getAxis("left").setTicks([list(enumerate(categories))])
        self.timeline.setYRange(-0.5, max(len(categories) - 0.5, 0.5), padding=0)
        self._compute()
        self.reset_zoom()

    def _compute(self):
        if self.statistics:
            self.rates = self.statistics.rates(INTERVALS[self.interval.currentIndex()])
            self._draw()

    def _draw(self):
        r = self.rates
        if r is None:
            return
        unit = self.unit.currentText()
        if unit == "packets/s":
            inbound, outbound = r.packets_in, r.packets_out
        else:
            factor = 8 if unit == "bits/s" else 1
            inbound, outbound = r.bytes_in * factor, r.bytes_out * factor
        self.values = {"In": inbound, "Out": outbound, "Total": inbound + outbound}
        edges = np.append(r.time, r.time[-1] + r.interval) if len(r.time) else np.zeros(1)
        for name, curve in self.curves.items():
            curve.setData(edges, self.values[name])
            curve.setVisible(self.checks[name].isChecked())
        peak = max((self.values[n].max() for n in self.values
                    if self.checks[n].isChecked() and len(self.values[n])), default=0)
        self.plot.setYRange(0, peak * 1.08 or 1, padding=0)
        self.plot.setLabel("left", unit)
        self._summarise()

    def reset_zoom(self):
        if self.rates is not None and len(self.rates.time):
            self.plot.setXRange(self.rates.time[0], self.rates.time[-1] + self.rates.interval,
                                padding=0.01)

    def _toggle_region(self, on):
        if on:
            (low, high), = [self.plot.viewRange()[0]]
            span = high - low
            self.region.setRegion((low + span * 0.4, low + span * 0.6))
        self.region.setVisible(on)
        self.button.setEnabled(on)
        self._summarise()

    def selection(self):
        """(start, stop) seconds of the selected range, or the whole capture."""
        if self.select.isChecked():
            return tuple(self.region.getRegion())
        return float("-inf"), float("inf")

    def _summarise(self):
        if not self.statistics:
            return
        start, stop = self.selection()
        packets = self.statistics.in_range(start, stop)
        sizes = self.statistics.lengths[packets]
        inbound = self.statistics.received[packets]
        seconds = self.statistics.seconds
        if self.select.isChecked():
            width, title = stop - start, f"Selection {start:.3f} - {stop:.3f} s"
        else:
            width, title = self.statistics.capture.duration, "Whole capture"
        mean = (f", mean {len(packets) / width:.1f} packets/s, {sizes.sum() / width:.0f} bytes/s"
                if width > 0 and len(seconds) else "")
        self.summary.setText(
            f"{title}: {len(packets)} packets, {sizes.sum()} bytes "
            f"(in {sizes[inbound].sum()}, out {sizes[~inbound].sum()}){mean}")

    def _hover(self, position):
        r = self.rates
        inside = r is not None and self.plot.plotItem.vb.sceneBoundingRect().contains(position)
        self.cursor.setVisible(bool(inside))
        if not inside or not len(r.time):
            self.readout.setText("")
            return
        x = self.plot.plotItem.vb.mapSceneToView(position).x()
        self.cursor.setPos(x)
        n = int((x - r.time[0]) // r.interval)
        if 0 <= n < len(r.time):
            values = "   ".join(f"{k} {v[n]:g}" for k, v in self.values.items()
                                if self.checks[k].isChecked())
            self.readout.setText(f"{r.time[n]:.2f} s   {values} {self.unit.currentText()}")

    def _emit_selection(self):
        start, stop = self.selection()
        packets = self.statistics.in_range(start, stop)
        self.show_packets.emit(packets.tolist(), f"time {start:.3f} - {stop:.3f} s")
