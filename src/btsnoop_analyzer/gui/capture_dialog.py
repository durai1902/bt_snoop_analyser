"""File > Capture from device: record and fetch a device's snoop log over adb."""
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QThread, Signal
from PySide6.QtWidgets import (QComboBox, QDialog, QFileDialog, QHBoxLayout, QLabel,
                               QMessageBox, QPushButton, QVBoxLayout)

from ..core.device import Adb, DeviceError

RESTART_WARNING = ("This turns on full Bluetooth snoop logging and restarts Bluetooth on the "
                   "device. Connected remotes and headsets will disconnect briefly.")
PRIVACY = ("A snoop log can contain link keys, typed text and recorded voice. Store and share "
           "it only if you are entitled to.")


class Task(QThread):
    succeeded = Signal(object)
    failed = Signal(str)

    def __init__(self, work, parent=None):
        super().__init__(parent)
        self.work = work

    def run(self):
        try:
            self.succeeded.emit(self.work())
        except (DeviceError, OSError) as exc:
            self.failed.emit(str(exc))


class CaptureDialog(QDialog):
    captured = Signal(str)  # path of the saved log

    def __init__(self, parent=None, adb=None):
        super().__init__(parent)
        self.adb = adb or Adb()
        self.task = None
        self.setWindowTitle("Capture from device")
        self.resize(560, 220)
        self.target = QComboBox()
        self.target.setEditable(True)
        self.target.lineEdit().setPlaceholderText("IP address, serial number or model name")
        self.refresh_button = QPushButton("Refresh")
        row = QHBoxLayout()
        row.addWidget(QLabel("Device"))
        row.addWidget(self.target, 1)
        row.addWidget(self.refresh_button)
        steps = QLabel("1. Start capture (optional, for a fresh log).\n"
                       "2. Reproduce the problem on the device.\n"
                       "3. Get log: saves it here and opens it.")
        privacy = QLabel(PRIVACY)
        privacy.setWordWrap(True)
        self.status = QLabel()
        self.status.setWordWrap(True)
        self.start_button = QPushButton("Start capture")
        self.fetch_button = QPushButton("Get log…")
        self.close_button = QPushButton("Close")
        buttons = QHBoxLayout()
        buttons.addWidget(self.start_button)
        buttons.addWidget(self.fetch_button)
        buttons.addStretch()
        buttons.addWidget(self.close_button)
        layout = QVBoxLayout(self)
        layout.addLayout(row)
        layout.addWidget(steps)
        layout.addWidget(privacy)
        layout.addWidget(self.status, 1)
        layout.addLayout(buttons)
        self.refresh_button.clicked.connect(self.refresh)
        self.start_button.clicked.connect(self.start)
        self.fetch_button.clicked.connect(self.fetch)
        self.close_button.clicked.connect(self.reject)

    # -- background work ----------------------------------------------------
    def _begin(self, message, work, done):
        if self.task:
            return
        self.status.setText(message)
        self._busy(True)
        self.task = Task(work, self)
        self.task.succeeded.connect(done)
        self.task.failed.connect(self.status.setText)
        self.task.finished.connect(self._finished)
        self.task.start()

    def _finished(self):
        self.task = None
        self._busy(False)

    def _busy(self, busy):
        for widget in (self.target, self.refresh_button, self.start_button, self.fetch_button,
                       self.close_button):
            widget.setEnabled(not busy)

    def reject(self):
        if not self.task:  # adb calls have timeouts, so this is never stuck for good
            super().reject()

    # -- actions --------------------------------------------------------------
    def refresh(self):
        def done(devices):
            typed = self.target.currentText()
            self.target.clear()
            self.target.addItems([d.serial for d in devices])
            if typed:
                self.target.setEditText(typed)
            self.status.setText("; ".join(f"{d.serial} {d.model} ({d.state})" for d in devices)
                                or "No device is connected. Type an IP address.")
        self._begin("Looking for devices…", self.adb.devices, done)

    def start(self):
        target = self.target.currentText()
        answer = QMessageBox.question(
            self, "Restart Bluetooth on the device?", RESTART_WARNING,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel)
        if answer != QMessageBox.StandardButton.Yes:
            return
        self._begin("Starting capture…", lambda: self.adb.start(target), lambda device: (
            self.status.setText(f"Capturing on {device.serial}. Reproduce the problem, then "
                                "press Get log.")))

    def fetch(self):
        target = self.target.currentText().strip()
        if not target:
            self.status.setText("Enter an IP address, serial number or model name")
            return
        name = f"btsnoop_{datetime.now():%Y%m%d_%H%M%S}.log"
        path, _ = QFileDialog.getSaveFileName(
            self, "Save snoop log (can contain keys and voice)", str(Path.home() / name),
            "BTSnoop captures (*.log *.bin);;All files (*)")
        if not path:
            return

        def done(note):
            self.status.setText(note or f"Saved {path}")
            if note:
                QMessageBox.information(self, "Log saved", note)
            self.captured.emit(path)
            self.accept()
        self._begin("Getting the log…", lambda: self.adb.fetch(target, path), done)
