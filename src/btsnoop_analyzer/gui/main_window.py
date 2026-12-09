from PySide6.QtCore import QObject, QThread, Qt, Signal, Slot
from PySide6.QtGui import QKeySequence
from PySide6.QtWidgets import (QDialog, QFileDialog, QMainWindow, QMessageBox, QPlainTextEdit,
                               QProgressBar, QTabWidget, QVBoxLayout)

from ..analysis.issues import detect
from ..analysis.statistics import Statistics
from ..core.capture import Capture
from ..core.reader import Cancelled
from ..filters.syntax import SYNTAX
from . import export_dialog
from .bar_view import BarView
from .bitrate_view import BitRateView
from .capture_dialog import CaptureDialog
from .common import mono_font
from .grid_view import GridView
from .packet_details import PacketView
from .packet_table import Options
from .tree_view import TreeTab

TITLE = "BT Snoop Analyzer"


class Loader(QObject):
    progress = Signal(int)
    loaded = Signal(object)
    failed = Signal(str)
    done = Signal()

    def __init__(self, path):
        super().__init__()
        self.path = path
        self.cancel = False

    @Slot()
    def run(self):
        try:
            capture = Capture(self.path, self.progress.emit, lambda: self.cancel)
            # in the worker, so the window stays live
            capture.issues = detect(capture)
            capture.statistics = Statistics(capture).warm()
            self.loaded.emit(capture)
        except Cancelled:
            pass
        except Exception as exc:  # report anything to the user instead of dying silently
            self.failed.emit(f"{type(exc).__name__}: {exc}")
        finally:
            self.done.emit()


class MainWindow(QMainWindow):
    capture_ready = Signal()

    def __init__(self):
        super().__init__()
        self.setWindowTitle(TITLE)
        self.resize(1250, 850)
        self.options = Options()
        self.capture = None
        self._thread = self._loader = None
        self.capture_dialog = None
        self.tabs = QTabWidget()
        self.tree = TreeTab(self.options)
        self.packets = PacketView(self.options)
        self.bitrate = BitRateView()
        self.bars = BarView()
        self.grid = GridView(self.options)
        self.tabs.addTab(self.tree, "Tree")
        self.tabs.addTab(self.bitrate, "BitRate View")
        self.tabs.addTab(self.bars, "Bar View")
        self.tabs.addTab(self.grid, "Grid View")
        self.tabs.addTab(self.packets, "Packets")
        self.setCentralWidget(self.tabs)
        self.progress = QProgressBar()
        self.progress.setMaximumWidth(180)
        self.progress.hide()
        self.statusBar().addPermanentWidget(self.progress)
        self.tree.node_selected.connect(self.statusBar().showMessage)
        self.tree.packet_activated.connect(self.show_packet)
        self.bitrate.packet_activated.connect(self.show_packet)
        for view in (self.bitrate, self.bars, self.grid):
            view.show_packets.connect(self.show_subset)
        self._menus()

    def _menus(self):
        bar = self.menuBar()
        file_menu = bar.addMenu("&File")
        file_menu.addAction("&Open…", QKeySequence.StandardKey.Open, self._choose_file)
        file_menu.addAction("&Capture from device…", QKeySequence("Ctrl+D"),
                            self._capture_from_device)
        file_menu.addAction("&Export…", QKeySequence("Ctrl+E"), self._export)
        file_menu.addSeparator()
        file_menu.addAction("E&xit", QKeySequence.StandardKey.Quit, self.close)
        tree_menu = bar.addMenu("&Tree View")
        tree_menu.addAction("&Expand node", lambda: self._expand(True))
        tree_menu.addAction("&Collapse node", lambda: self._expand(False))
        tree_menu.addAction("Expand &all", self.tree.tree.expandAll)
        tree_menu.addAction("Collapse a&ll", self.tree.tree.collapseAll)
        view_menu = bar.addMenu("&View")
        local = view_menu.addAction("Show times in &local time zone")
        local.setCheckable(True)
        local.toggled.connect(self._set_local_time)
        analysis_menu = bar.addMenu("&Analysis")
        analysis_menu.addAction("&Issue analysis", QKeySequence("Ctrl+I"), self.show_issues)
        analysis_menu.addAction("Display &filter", QKeySequence("Ctrl+L"),
                                lambda: self._focus(self.packets.filter_bar.expression))
        analysis_menu.addAction("&Clear filter", self.packets.filter_bar.clear)
        analysis_menu.addSeparator()
        search = self.packets.filter_bar
        analysis_menu.addAction("&Search", QKeySequence.StandardKey.Find,
                                lambda: self._focus(search.needle))
        analysis_menu.addAction("Find &next", QKeySequence("F3"), lambda: search.search(1))
        analysis_menu.addAction("Find &previous", QKeySequence("Shift+F3"),
                                lambda: search.search(-1))
        help_menu = bar.addMenu("&Help")
        help_menu.addAction("&Filter syntax", self._filter_help)
        help_menu.addAction("&About", lambda: QMessageBox.about(
            self, TITLE, "Hierarchical Bluetooth HCI snoop log analyzer."))

    def _capture_from_device(self):
        if self.capture_dialog is None:  # kept, so the device name survives reopening
            self.capture_dialog = CaptureDialog(self)
            self.capture_dialog.captured.connect(self.open_file)
        self.capture_dialog.status.clear()
        self.capture_dialog.show()
        self.capture_dialog.raise_()
        self.capture_dialog.refresh()

    def _export(self):
        if self.capture is None:
            self.statusBar().showMessage("Open a capture before exporting")
            return
        message = export_dialog.run(self, self.capture, self.packets.listed_packets(),
                                    self.packets.selected_packets())
        if message:
            self.statusBar().showMessage(message)

    def _focus(self, widget):
        self.tabs.setCurrentWidget(self.packets)
        widget.setFocus()

    def show_issues(self):
        if self.capture is not None:
            self.tabs.setCurrentWidget(self.tree)
            self.tree.issue_root.setExpanded(True)
            self.tree.tree.setCurrentItem(self.tree.issue_root)

    def _filter_help(self):
        dialog = QDialog(self)
        dialog.setWindowTitle("Display filter syntax")
        dialog.resize(720, 640)
        text = QPlainTextEdit(SYNTAX)
        text.setReadOnly(True)
        text.setFont(mono_font())
        QVBoxLayout(dialog).addWidget(text)
        dialog.show()

    def _expand(self, expanded):
        item = self.tree.tree.currentItem()
        if item:
            item.setExpanded(expanded)

    def _set_local_time(self, local):
        self.options.local_time = local
        if self.capture is not None:
            self.tree.set_capture(self.capture, self.tree.statistics, self.capture.issues)
            self.packets.table.viewport().update()
            self.grid.refresh()

    def _choose_file(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "Open BTSnoop capture", "", "BTSnoop captures (*.bin *.log *.cfa);;All files (*)")
        if path:
            self.open_file(path)

    def open_file(self, path):
        if self._thread:
            self.statusBar().showMessage("A capture is already loading")
            return
        self.tree.audio.player.stop()
        self._thread = QThread(self)
        self._loader = Loader(path)
        self._loader.moveToThread(self._thread)
        self._thread.started.connect(self._loader.run)
        self._loader.progress.connect(self.progress.setValue)
        self._loader.loaded.connect(self._loaded)
        self._loader.failed.connect(self._failed)
        self._loader.done.connect(self._thread.quit, Qt.ConnectionType.DirectConnection)
        self._thread.finished.connect(self._finished)
        self.progress.setValue(0)
        self.progress.show()
        self.statusBar().showMessage(f"Loading {path}…")
        self._thread.start()

    @Slot(object)
    def _loaded(self, capture):
        self.tree.audio.release()
        previous, self.capture = self.capture, capture
        self.setWindowTitle(f"{capture.reader.path.name} - {TITLE}")
        statistics = capture.statistics
        self.packets.set_capture(capture)
        self.tree.set_capture(capture, statistics, capture.issues)
        for view in (self.bitrate, self.bars, self.grid):
            view.set_capture(statistics)
        if previous is not None:
            previous.close()
        self.capture_ready.emit()

    @Slot(str)
    def _failed(self, message):
        self.statusBar().showMessage(message)
        QMessageBox.critical(self, "Cannot open capture", message)

    @Slot()
    def _finished(self):
        self.progress.hide()
        self._thread.deleteLater()
        self._thread = self._loader = None

    def show_packet(self, packet):
        self.tabs.setCurrentWidget(self.packets)
        self.packets.goto(packet)

    def show_subset(self, packets, description):
        self.tabs.setCurrentWidget(self.packets)
        self.packets.show_subset(packets, description)

    def closeEvent(self, event):
        if self.capture_dialog and self.capture_dialog.task:
            self.capture_dialog.task.wait()  # every adb call has a timeout
        self.tree.audio.release()
        if self._thread:
            self._loader.cancel = True
            self._thread.quit()
            self._thread.wait()
        super().closeEvent(event)
