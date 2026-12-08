"""Audio Sessions panel, on synthetic voice traffic."""
import os
import time
import wave

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PySide6")

from atvv_traffic import frames, session, sine  # noqa: E402
from conftest import build  # noqa: E402
from PySide6.QtCore import Qt  # noqa: E402
from PySide6.QtWidgets import QApplication, QFileDialog, QMessageBox  # noqa: E402
from traffic import records  # noqa: E402

from btsnoop_analyzer.core.capture import Capture  # noqa: E402
from btsnoop_analyzer.gui import audio_panel, export_dialog  # noqa: E402
from btsnoop_analyzer.gui.audio_player import Player, unavailable  # noqa: E402
from btsnoop_analyzer.gui.main_window import Loader, MainWindow  # noqa: E402


def finish_decoding(app, panel):
    for worker in list(panel._workers):
        worker.wait()
    app.processEvents()


def open_window(path):
    app = QApplication.instance() or QApplication([])
    window, loaded = MainWindow(), []
    loader = Loader(str(path))
    loader.loaded.connect(loaded.append)
    loader.run()
    window._loaded(loaded[0])
    node = window.tree.tree.findItems(
        "Audio Sessions", Qt.MatchFlag.MatchStartsWith | Qt.MatchFlag.MatchRecursive)[0]
    window.tree.tree.setCurrentItem(node)
    return app, window


@pytest.mark.parametrize("threaded", [False, True])
def test_play_and_save(make_capture, tmp_path, monkeypatch, threaded):
    if threaded:
        monkeypatch.setattr(audio_panel, "THREAD_BYTES", 0)
    app, window = open_window(make_capture(build(records(session(frames(sine(256 * 40)))))))
    panel = window.tree.audio
    assert window.tree.details.currentWidget() is panel and "inferred" in audio_panel.INFERRED
    assert [panel.model.data(panel.model.index(0, c)) for c in (6, 7, 8, 9)] == [
        "ADPCM 16 kHz", "16000", "40", "0"]
    panel.select_session(0)
    finish_decoding(app, panel)
    assert len(panel.audio.samples) == 256 * 40 and panel.save_button.isEnabled()

    panel.play()  # must not raise, with or without an audio device
    app.processEvents()
    panel.player.pause()
    panel.play()
    panel.stop()
    assert panel.player.status == "stopped"

    out = tmp_path / "voice.wav"
    asked = []
    monkeypatch.setattr(QMessageBox, "warning",
                        lambda *a: asked.append(a[2]) or QMessageBox.StandardButton.Save)
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a: (str(out), ""))
    panel.save()
    assert "voice" in asked[0]
    with wave.open(str(out)) as w:
        assert (w.getframerate(), w.getnframes()) == (16000, 256 * 40)

    assert export_dialog.write_voice(window.capture, tmp_path / "all") == 1
    opened = []
    panel.packet_activated.connect(opened.append)
    panel.table.doubleClicked.emit(panel.model.index(0, 0))
    assert opened == [window.capture.analysis.voice.voices[0].sessions[0].start]
    window.close()
    assert panel.capture is None


def test_undecodable_session_cannot_be_played(make_capture):
    app, window = open_window(
        make_capture(build(records(session(frames(sine(512)), version=0x0100)))))
    panel = window.tree.audio
    panel.select_session(0)
    assert "ATVV version 1.0" in panel.status.text()
    assert not panel.play_button.isEnabled() and not panel.save_button.isEnabled()
    window.close()


def test_no_audio_device_keeps_save(make_capture, monkeypatch):
    monkeypatch.setattr(audio_panel, "unavailable", lambda rate: "No audio output device")
    app, window = open_window(make_capture(build(records(session(frames(sine(512)))))))
    panel = window.tree.audio
    panel.select_session(0)
    assert not panel.play_button.isEnabled() and panel.save_button.isEnabled()
    assert "No audio output device" in panel.status.text()
    window.close()


def test_sample_panel_selects_every_session(sample):
    app, window = open_window(sample)
    panel = window.tree.audio
    for n in range(panel.model.rowCount()):
        panel.select_session(n)
        finish_decoding(app, panel)
        assert panel.audio.decodable and len(panel.audio.samples)
    window.close()


def test_real_device_advances_and_finishes():
    """Plays silence; skipped where there is no usable output device."""
    app = QApplication.instance() or QApplication([])
    if reason := unavailable(16000):
        pytest.skip(reason)
    player, positions, failures = Player(), [], []
    player.position.connect(positions.append)
    player.failed.connect(failures.append)
    assert player.play(bytes(16000), 16000), failures  # half a second
    deadline = time.monotonic() + 5
    while player.status != "stopped" and time.monotonic() < deadline:
        app.processEvents()
        time.sleep(0.01)
    assert player.status == "stopped" and positions[-1] == pytest.approx(0.5)
