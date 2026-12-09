"""Capture from device, against a fake adb."""
import os

import pytest

from btsnoop_analyzer.core.device import LOG, Adb, DeviceError, parse_devices

LISTING = """List of devices attached
192.0.2.10:5555\tdevice product:tv model:Living_TV device:box transport_id:1
ABC123\tunauthorized transport_id:2
"""


class Fake:
    def __init__(self, listing=LISTING, mode="full", rootable=True, content=b"x" * 40):
        self.listing, self.mode, self.rootable, self.content = listing, mode, rootable, content
        self.calls = []

    def __call__(self, arguments, timeout=30):
        self.calls.append(arguments)
        if arguments[0] == "devices":
            return self.listing
        if arguments[0] == "connect":
            return "failed to connect"
        command = arguments[2:]
        if command == ["root"]:
            return "" if self.rootable else "adbd cannot run as root in production builds"
        if command[:2] == ["shell", "getprop"]:
            return self.mode
        if command[0] == "pull":
            if not self.rootable:
                raise DeviceError("Permission denied")
            with open(command[2], "wb") as out:
                out.write(self.content)
        return ""


def test_parse_and_resolve():
    assert [(d.serial, d.state, d.model) for d in parse_devices(LISTING)] == [
        ("192.0.2.10:5555", "device", "Living_TV"), ("ABC123", "unauthorized", "")]
    adb = Adb(Fake())
    for target in ("192.0.2.10", "192.0.2.10:5555", "living_tv", "box"):
        assert adb.resolve(target).serial == "192.0.2.10:5555"
    with pytest.raises(DeviceError, match="Accept the debugging prompt"):
        adb.resolve("ABC123")
    with pytest.raises(DeviceError, match="No device found"):
        adb.resolve("192.0.2.99")
    for bad in ("", "-s", "a b"):
        with pytest.raises(DeviceError):
            adb.resolve(bad)


def test_start_restarts_bluetooth():
    fake = Fake()
    Adb(fake, sleep=lambda _: None).start("box")
    shell = [c[3:] for c in fake.calls if "shell" in c]
    assert shell[-2:] == [["svc", "bluetooth", "disable"], ["svc", "bluetooth", "enable"]]
    with pytest.raises(DeviceError, match="Could not enable"):
        Adb(Fake(mode="disabled"), sleep=lambda _: None).start("box")


def test_fetch(tmp_path):
    out = tmp_path / "a.log"
    fake = Fake()
    assert Adb(fake).fetch("box", out) == "" and out.read_bytes() == b"x" * 40
    assert any(c[2:4] == ["pull", LOG] for c in fake.calls)
    assert "filtered" in Adb(Fake(mode="filtered")).fetch("box", out)
    for fake, message in ((Fake(rootable=False), "adb root"), (Fake(content=b""), "empty")):
        with pytest.raises(DeviceError, match=message):
            Adb(fake).fetch("box", tmp_path / "b.log")
    assert os.listdir(tmp_path) == ["a.log"]


def test_dialog_fetches_and_opens(tmp_path, monkeypatch):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication, QFileDialog

    from btsnoop_analyzer.gui.capture_dialog import CaptureDialog
    app = QApplication.instance() or QApplication([])
    out = tmp_path / "a.log"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a: (str(out), ""))
    dialog, opened = CaptureDialog(adb=Adb(Fake())), []
    dialog.captured.connect(opened.append)
    dialog.target.setEditText("box")
    dialog.fetch()
    dialog.task.wait()
    for _ in range(3):
        app.processEvents()
    assert opened == [str(out)] and out.exists()
