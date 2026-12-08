"""PCM playback. Every failure is reported as text; nothing here may raise."""
from PySide6.QtCore import QBuffer, QByteArray, QIODevice, QObject, QTimer, Signal

try:
    from PySide6.QtMultimedia import QAudioFormat, QAudioSink, QMediaDevices
except ImportError as exc:  # missing module or system audio libraries
    QAudioSink = None
    _IMPORT_ERROR = str(exc)


def _format(rate):
    fmt = QAudioFormat()
    fmt.setSampleRate(rate)
    fmt.setChannelCount(1)
    fmt.setSampleFormat(QAudioFormat.SampleFormat.Int16)
    return fmt


def unavailable(rate: int) -> str:
    """Why audio cannot be played at this rate, or ""."""
    if QAudioSink is None:
        return f"Qt Multimedia is not available: {_IMPORT_ERROR}"
    device = QMediaDevices.defaultAudioOutput()
    if device.isNull():
        return "No audio output device"
    if not device.isFormatSupported(_format(rate)):
        return f"The audio device does not accept {rate} Hz mono"
    return ""


class Player(QObject):
    position = Signal(float)  # seconds
    state = Signal(str)  # "playing", "paused", "stopped"
    failed = Signal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._sink = self._buffer = None
        self._rate, self._from = 8000, 0.0
        self.status = "stopped"
        self._timer = QTimer(self)
        self._timer.setInterval(40)
        self._timer.timeout.connect(self._tick)

    def _set(self, status):
        self.status = status
        self.state.emit(status)

    def play(self, pcm: bytes, rate: int, start: float = 0.0) -> bool:
        self.stop()
        if reason := unavailable(rate):
            self.failed.emit(reason)
            return False
        offset = min(int(start * rate) * 2, len(pcm))
        self._rate, self._from = rate, offset / 2 / rate
        self._buffer = QBuffer(self)
        self._buffer.setData(QByteArray(pcm[offset:]))
        self._buffer.open(QIODevice.OpenModeFlag.ReadOnly)
        self._sink = QAudioSink(QMediaDevices.defaultAudioOutput(), _format(rate), self)
        self._sink.start(self._buffer)
        # compared by name: the enum class is QtAudio or QAudio depending on the Qt version
        if self._sink.error().name != "NoError":
            error = self._sink.error().name
            self.stop()
            self.failed.emit(f"The audio device could not be opened ({error})")
            return False
        self._timer.start()
        self._set("playing")
        return True

    def pause(self):
        if self.status == "playing":
            self._sink.suspend()
            self._timer.stop()
            self._set("paused")

    def resume(self):
        if self.status == "paused":
            self._sink.resume()
            self._timer.start()
            self._set("playing")

    def stop(self):
        self._timer.stop()
        if self._sink is not None:
            self._sink.stop()
            self._sink.deleteLater()
            self._buffer.close()
            self._buffer.deleteLater()
            self._sink = self._buffer = None
        if self.status != "stopped":
            self._set("stopped")

    def _tick(self):
        sink = self._sink
        if sink is None:
            return
        # data handed to the device but not yet heard
        queued = max(sink.bufferSize() - sink.bytesFree(), 0) / 2 / self._rate
        heard = max(sink.processedUSecs() / 1e6 - queued, 0.0)
        if self._buffer.atEnd() and sink.state().name == "IdleState":
            end = self._from + self._buffer.size() / 2 / self._rate
            self.stop()
            self.position.emit(end)
            return
        self.position.emit(self._from + heard)
