"""File > Export: what, which packets, format and masking."""
from pathlib import Path

from PySide6.QtWidgets import (QCheckBox, QComboBox, QDialog, QDialogButtonBox, QFileDialog,
                               QFormLayout, QMessageBox)

from ..exporters import csv_exporter, html_report, identity_export, json_exporter
from ..exporters.common import ExportCancelled
from ..profiles import atvv_audio
from .audio_panel import WARNING
from .common import Progress

REPORT, PACKETS, STATISTICS, ISSUES = ("Analysis report", "Packets", "Statistics",
                                       "Issue report")
VOICE = "Voice sessions (WAV)"
DEVICES = "Device identity"
FORMATS = {REPORT: ("HTML",), PACKETS: ("CSV", "JSON"), STATISTICS: ("CSV", "JSON"),
           ISSUES: ("HTML", "CSV", "JSON"), DEVICES: ("CSV", "JSON"), VOICE: ("WAV",)}


class ExportDialog(QDialog):
    def __init__(self, parent, total, listed, selected):
        super().__init__(parent)
        self.setWindowTitle("Export")
        self.what = QComboBox()
        self.what.addItems(list(FORMATS))
        self.format = QComboBox()
        self.scope = QComboBox()
        self.scope.addItem(f"All packets ({total})", "all")
        self.scope.addItem(f"Packets listed in the Packets tab ({listed})", "listed")
        if selected:
            self.scope.addItem(f"Selected packets ({selected})", "selected")
        self.keys = QCheckBox("Include encryption keys")
        self.values = QCheckBox("Mask attribute values (may hold audio or typed text)")
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok
                                   | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        form = QFormLayout(self)
        form.addRow("Export", self.what)
        form.addRow("Format", self.format)
        form.addRow("Packets", self.scope)
        form.addRow(self.keys)
        form.addRow(self.values)
        form.addRow(buttons)
        self.what.currentTextChanged.connect(self._update)
        self._update(self.what.currentText())

    def _update(self, what):
        self.format.clear()
        self.format.addItems(list(FORMATS[what]))
        for widget in (self.scope, self.keys, self.values):
            widget.setEnabled(what == PACKETS)


def write(capture, what, fmt, path, packets=(), include_keys=False, mask_values=False,
          progress=None):
    module = csv_exporter if fmt == "CSV" else json_exporter
    if what == VOICE:
        write_voice(capture, path, progress)
    elif what == DEVICES:
        (identity_export.export_csv if fmt == "CSV" else identity_export.export_json)(
            capture, path)
    elif what == PACKETS:
        module.export_packets(capture, packets, path, include_keys, mask_values, progress)
    elif what == STATISTICS:
        module.export_statistics(capture, path)
    elif what == ISSUES and fmt != "HTML":
        module.export_issues(capture, capture.issues, path)
    else:
        html_report.export_report(capture, capture.issues, path, issues_only=what == ISSUES)


def voice_files(capture):
    """(file name, voice, session) for every session that can be decoded."""
    for number, voice in sorted(capture.analysis.voice.voices.items()):
        for n, session in enumerate(voice.sessions):
            if not atvv_audio.problem(voice, session):
                yield atvv_audio.file_name(capture, number, n, session), voice, session


def write_voice(capture, folder, progress=None) -> int:
    """One WAV per session. Returns the number written."""
    folder, files = Path(folder), list(voice_files(capture))
    folder.mkdir(parents=True, exist_ok=True)
    written = 0
    for n, (name, voice, session) in enumerate(files):
        if progress and progress(n, len(files)) is False:
            raise ExportCancelled
        audio = atvv_audio.decode_session(capture, voice, session)
        if len(audio.samples):
            atvv_audio.write_wav(folder / name, audio, protect=capture.reader.path)
            written += 1
    return written


def _run_voice(parent, capture) -> str:
    names = [name for name, _, _ in voice_files(capture)]
    if not names:
        return "No decodable voice sessions in this capture"
    buttons = QMessageBox.StandardButton.Ok | QMessageBox.StandardButton.Cancel
    if QMessageBox.warning(parent, "Export recorded voice", WARNING, buttons,
                           QMessageBox.StandardButton.Cancel) != QMessageBox.StandardButton.Ok:
        return ""
    folder = QFileDialog.getExistingDirectory(
        parent, "Folder for the WAV files (they can contain voice)",
        str(capture.reader.path.parent))
    if not folder:
        return ""
    existing = sum((Path(folder) / name).exists() for name in names)
    if existing and QMessageBox.question(
            parent, "Replace files?", f"{existing} file(s) already exist. Replace them?"
    ) != QMessageBox.StandardButton.Yes:
        return ""
    progress = Progress(parent, "Decoding voice sessions…")
    try:
        count = write_voice(capture, folder, progress)
    except ExportCancelled:
        return "Export cancelled"
    except (OSError, ValueError) as exc:
        QMessageBox.critical(parent, "Export failed", str(exc))
        return f"Export failed: {exc}"
    finally:
        progress.close()
    return f"Wrote {count} WAV file(s) to {folder}"


def run(parent, capture, listed, selected) -> str:
    """Show the dialog and export. Returns a status message, or "" if cancelled."""
    dialog = ExportDialog(parent, len(capture), len(listed), len(selected))
    if dialog.exec() != QDialog.DialogCode.Accepted:
        return ""
    what, fmt = dialog.what.currentText(), dialog.format.currentText()
    if what == VOICE:
        return _run_voice(parent, capture)
    suffix = fmt.lower()
    name = f"{capture.reader.path.stem}_{what.split()[-1].lower()}.{suffix}"
    path, _ = QFileDialog.getSaveFileName(
        parent, "Export", str(capture.reader.path.with_name(name)), f"{fmt} (*.{suffix})")
    if not path:
        return ""
    packets = {"all": range(len(capture)), "listed": listed,
               "selected": selected}[dialog.scope.currentData()]
    progress = Progress(parent, "Exporting…")
    try:
        write(capture, what, fmt, path, packets, dialog.keys.isChecked(),
              dialog.values.isChecked(), progress)
    except ExportCancelled:
        return "Export cancelled"
    except (OSError, ValueError) as exc:
        QMessageBox.critical(parent, "Export failed", str(exc))
        return f"Export failed: {exc}"
    finally:
        progress.close()
    return f"Exported {path}"
