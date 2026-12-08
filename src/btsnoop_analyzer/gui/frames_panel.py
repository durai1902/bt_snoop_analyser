"""Frames of one voice session, with an option to show only the damaged ones."""
from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QCheckBox, QVBoxLayout, QWidget

from ..profiles import atvv_frames
from .common import Table
from .content import Rows
from .rows_model import RowsModel

HEADERS = ("Seq", "Packets", "Pieces", "Bytes", "Status", "Gap (ms)", "Problem")


def frame_rows(report, problems_only=False):
    rows, previous = [], None
    for frame in report.frames:
        gap = None if previous is None else round((frame.first - previous) / 1000, 3)
        previous = frame.first
        if problems_only and not frame.problems and not frame.stalled:
            continue
        status = "inconsistent" if frame.inconsistent else frame.status
        problem = frame.problems + (["stream stall starts here"] if frame.stalled else [])
        rows.append((
            frame.packets[0], "-" if frame.seq is None else f"0x{frame.seq:04X}",
            f"{frame.packets[0] + 1}-{frame.packets[-1] + 1}",
            f"{len(frame.packets)}/{report.pieces_per_frame}", frame.received, status, gap,
            "; ".join(problem)))
    return rows


class FramesPanel(QWidget):
    packet_activated = Signal(int)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.report = None
        self.problems_only = QCheckBox("Problems only")
        self.model = RowsModel(self)
        self.table = Table()
        self.table.setModel(self.model)
        self.table.setSortingEnabled(True)
        self.table.horizontalHeader().setStretchLastSection(False)
        self.table.setToolTip("Double-click to open the first packet of the frame")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(self.problems_only)
        layout.addWidget(self.table)
        self.problems_only.toggled.connect(self._fill)
        self.table.doubleClicked.connect(
            lambda index: self.packet_activated.emit(self.model.packet(index.row())))

    def set_content(self, capture, number, session):
        voice = capture.analysis.voice.voices[number]
        self.report = atvv_frames.assemble(capture, voice, voice.sessions[session])
        self._fill()

    def _fill(self):
        if self.report is None:
            return
        self.table.horizontalHeader().setSortIndicator(-1, Qt.SortOrder.AscendingOrder)
        self.model.set_rows(Rows(HEADERS, frame_rows(self.report, self.problems_only.isChecked())))
        self.table.resizeColumnsToContents()
