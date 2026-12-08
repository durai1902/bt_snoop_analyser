"""Audio Sessions: table of inferred voice sessions with waveform, playback and WAV save."""
from pathlib import Path

import numpy as np
import pyqtgraph as pg
from PySide6.QtCore import QSignalBlocker, Qt, QThread, Signal
from PySide6.QtWidgets import (QFileDialog, QHBoxLayout, QLabel, QMessageBox, QPushButton,
                               QSlider, QSplitter, QVBoxLayout, QWidget)

from ..profiles import atvv_audio
from .audio_player import Player, unavailable
from .charts import BLUE, INK, plot_widget
from .common import Table
from .content import Rows
from .rows_model import RowsModel

HEADERS = ("#", "Start", "Stop", "Seconds", "Notifications", "Bytes", "Codec", "Sample rate",
           "Frames", "Missing frames")
CODECS = {0x0001: "ADPCM 8 kHz", 0x0002: "ADPCM 16 kHz"}
THREAD_BYTES = 16_000  # larger sessions take over ~100 ms to decode and count
INFERRED = ("Voice audio, inferred from ATVV message patterns "
            "(no GATT discovery confirms what these attributes are)")
CONFIRMED = "Voice audio, confirmed by GATT discovery of the ATV Voice UUIDs"
WARNING = ("A WAV file of this session is a recording and can contain voice. "
           "Save and share it only if you are entitled to.")


def codec_text(session) -> str:
    if session.codec is None:
        return "not seen (8 kHz assumed)"
    return CODECS.get(session.codec, f"unknown 0x{session.codec:04X}")


def clock(seconds: float) -> str:
    return f"{int(seconds) // 60:02d}:{int(seconds) % 60:02d}"


class Decoder(QThread):
    """Decodes from copied bytes, so the capture may be closed meanwhile."""
    decoded = Signal(object, object)  # key, DecodedAudio

    def __init__(self, key, chunks, voice, session, parent=None):
        super().__init__(parent)
        self.key, self.chunks, self.voice, self.session = key, chunks, voice, session

    def run(self):
        try:
            audio = atvv_audio.decode_chunks(self.chunks, self.voice.frame_size,
                                             self.voice.chunk_size, self.session.sample_rate)
            atvv_audio.annotate(audio, self.session)
        except Exception as exc:  # report instead of leaving the panel waiting
            audio = atvv_audio.DecodedAudio(error=f"decoding failed: {exc}")
        self.decoded.emit(self.key, audio)


class AudioPanel(QWidget):
    packet_activated = Signal(int)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.capture = self.voice = None
        self.number = -1
        self.current = None  # session index
        self.audio = None  # DecodedAudio of the current session
        self._cache = {}  # (connection number, session index) -> DecodedAudio
        self._workers = set()
        self.player = Player(self)

        self.title = title = QLabel()
        title.setWordWrap(True)
        self.model = RowsModel(self)
        self.table = Table()
        self.table.setModel(self.model)
        self.table.setSortingEnabled(True)
        self.table.horizontalHeader().setStretchLastSection(False)
        self.table.setToolTip("Double-click to open the start packet")

        self.wave = plot_widget()
        self.wave.setMouseEnabled(x=True, y=False)
        self.wave.setLabel("bottom", "seconds")
        self.wave.setYRange(-32768, 32767, padding=0)
        self.wave.getAxis("left").setTicks([[(-32768, "-1"), (0, "0"), (32767, "1")]])
        self.curve = self.wave.plot(pen=pg.mkPen(BLUE))
        self.curve.setDownsampling(auto=True, method="peak")
        self.curve.setClipToView(True)
        self.playhead = pg.InfiniteLine(angle=90, pen=pg.mkPen(INK, width=2))
        self.wave.addItem(self.playhead, ignoreBounds=True)

        self.play_button = QPushButton("Play")
        self.pause_button = QPushButton("Pause")
        self.stop_button = QPushButton("Stop")
        self.save_button = QPushButton("Save WAV…")
        self.slider = QSlider(Qt.Orientation.Horizontal)
        self.time = QLabel()
        self.status = QLabel()
        self.status.setWordWrap(True)
        controls = QHBoxLayout()
        for widget in (self.play_button, self.pause_button, self.stop_button):
            controls.addWidget(widget)
        controls.addWidget(self.slider, 1)
        controls.addWidget(self.time)
        controls.addWidget(self.save_button)

        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.addWidget(self.table)
        splitter.addWidget(self.wave)
        splitter.setSizes([260, 240])
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(title)
        layout.addWidget(splitter, 1)
        layout.addLayout(controls)
        layout.addWidget(self.status)

        self.table.selectionModel().currentRowChanged.connect(
            lambda current, _: self._select_row(current.row()))
        self.table.doubleClicked.connect(
            lambda index: self.packet_activated.emit(self.model.packet(index.row())))
        self.play_button.clicked.connect(self.play)
        self.pause_button.clicked.connect(self.player.pause)
        self.stop_button.clicked.connect(self.stop)
        self.save_button.clicked.connect(self.save)
        self.slider.sliderMoved.connect(self._show_position)
        self.slider.sliderReleased.connect(self._seek)
        self.player.position.connect(self._moved)
        self.player.state.connect(lambda _: self._buttons())
        self.player.failed.connect(self.status.setText)
        self._clear()

    # -- content -------------------------------------------------------------
    def set_content(self, capture, number):
        """Show the sessions of one connection."""
        self.player.stop()
        if capture is not self.capture:
            self._cache.clear()
        self.capture, self.number = capture, number
        self.voice = capture.analysis.voice.voices[number]
        basis = CONFIRMED if capture.analysis.voice_confirmed(number) else INFERRED
        self.title.setText(basis)
        self.title.setToolTip(basis)
        rows = []
        for n, s in enumerate(self.voice.sessions):
            info = atvv_audio.decode_session(capture, self.voice, s, decode_audio=False)
            counts = (info.frames, info.missing_frames) if info.decodable else (None, None)
            rows.append((s.start, n + 1, s.start + 1, None if s.stop is None else s.stop + 1,
                         None if s.duration is None else round(s.duration, 3), s.notifications,
                         s.bytes, codec_text(s),
                         "-" if s.sample_rate is None else s.sample_rate, *counts))
        self.table.horizontalHeader().setSortIndicator(-1, Qt.SortOrder.AscendingOrder)
        self.model.set_rows(Rows(HEADERS, rows))
        self.table.resizeColumnsToContents()
        self._clear()

    def release(self):
        """Forget the capture (another is being loaded, or the window closes)."""
        self.player.stop()
        for worker in list(self._workers):
            worker.wait()
        self._cache.clear()
        self.capture = self.voice = None
        self._clear()

    def _clear(self):
        self.current = self.audio = None
        self.curve.setData([], [])
        self.playhead.setPos(0)
        self.slider.setRange(0, 0)
        self.time.setText("00:00 / 00:00")
        self.status.setText("Select a session")
        self._buttons()

    def select_session(self, index: int):
        for row in range(self.model.rowCount()):
            if int(self.model.data(self.model.index(row, 0))) == index + 1:
                self.table.selectRow(row)

    def _select_row(self, row):
        if row < 0 or self.voice is None:
            return
        index = int(self.model.data(self.model.index(row, 0))) - 1
        if index == self.current:
            return
        self.player.stop()
        self._clear()
        self.current = index
        key = (self.number, index)
        session = self.voice.sessions[index]
        if key in self._cache:
            self._show(key, self._cache[key])
        elif atvv_audio.problem(self.voice, session) or session.bytes <= THREAD_BYTES:
            self._show(key, atvv_audio.decode_session(self.capture, self.voice, session))
        else:
            self.status.setText("Decoding…")
            worker = Decoder(key, atvv_audio.collect(self.capture, session), self.voice, session,
                             self)
            worker.decoded.connect(self._decoded)
            worker.finished.connect(lambda w=worker: self._workers.discard(w))
            self._workers.add(worker)
            worker.start()

    def _decoded(self, key, audio):
        worker = self.sender()
        # a result for a capture that has since been replaced must not be cached
        if worker is not None and worker.voice is self.voice:
            self._show(key, audio)

    def _show(self, key, audio):
        self._cache[key] = audio
        if key != (self.number, self.current):
            return
        self.audio = audio
        notes = [audio.error] if audio.error else list(audio.warnings)
        if audio.decodable and (reason := unavailable(audio.sample_rate)):
            notes.append(f"Playback disabled. {reason}")
        self.status.setText("; ".join(notes) or "Ready")
        if len(audio.samples):
            step = 1 / audio.sample_rate
            self.curve.setData(x=np.arange(len(audio.samples)) * step, y=audio.samples)
            self.wave.setXRange(0, audio.seconds, padding=0)
            self.slider.setRange(0, int(audio.seconds * 1000))
            self._show_position(0)
        self._buttons()

    # -- playback -------------------------------------------------------------
    def _has_audio(self):
        return self.audio is not None and self.audio.decodable and len(self.audio.samples) > 0

    def _buttons(self):
        has = self._has_audio()
        playable = has and not unavailable(self.audio.sample_rate)
        self.play_button.setEnabled(playable and self.player.status != "playing")
        self.pause_button.setEnabled(self.player.status == "playing")
        self.stop_button.setEnabled(self.player.status != "stopped")
        self.slider.setEnabled(has)
        self.save_button.setEnabled(has)

    def play(self):
        if self.player.status == "paused":
            self.player.resume()
        elif self._has_audio():
            start = self.slider.value() / 1000
            if start >= self.audio.seconds - 0.05:
                start = 0.0
            self.player.play(self.audio.samples.tobytes(), self.audio.sample_rate, start)

    def stop(self):
        self.player.stop()
        if self._has_audio():
            self._moved(0.0)

    def _seek(self):
        if self.player.status == "stopped":
            return
        paused = self.player.status == "paused"
        if self.player.play(self.audio.samples.tobytes(), self.audio.sample_rate,
                            self.slider.value() / 1000) and paused:
            self.player.pause()

    def _moved(self, seconds):
        if not self.slider.isSliderDown():
            with QSignalBlocker(self.slider):
                self.slider.setValue(int(seconds * 1000))
            self._show_position(int(seconds * 1000))

    def _show_position(self, milliseconds):
        self.playhead.setPos(milliseconds / 1000)
        total = self.audio.seconds if self.audio else 0
        self.time.setText(f"{clock(milliseconds / 1000)} / {clock(total)}")

    # -- saving ---------------------------------------------------------------
    def save(self):
        if not self._has_audio():
            return
        answer = QMessageBox.warning(
            self, "Save WAV: recorded voice", WARNING,
            QMessageBox.StandardButton.Save | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel)
        if answer != QMessageBox.StandardButton.Save:
            return
        session = self.voice.sessions[self.current]
        name = atvv_audio.file_name(self.capture, self.number, self.current, session)
        path, _ = QFileDialog.getSaveFileName(
            self, "Save WAV (can contain voice)",
            str(Path(self.capture.reader.path).with_name(name)), "WAV audio (*.wav)")
        if not path:
            return
        try:
            atvv_audio.write_wav(path, self.audio, protect=self.capture.reader.path)
        except (OSError, ValueError) as exc:
            QMessageBox.critical(self, "Cannot save", str(exc))
            return
        self.status.setText(f"Saved {path}")
