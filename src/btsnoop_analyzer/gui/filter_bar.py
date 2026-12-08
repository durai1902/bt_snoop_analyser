"""Display filter with history, and find next/previous."""
from PySide6.QtCore import QSettings, Signal
from PySide6.QtWidgets import (QComboBox, QHBoxLayout, QLabel, QLineEdit, QPushButton,
                               QToolButton, QWidget)

HISTORY_KEY, HISTORY_SIZE = "filter/history", 20


class FilterBar(QWidget):
    applied = Signal(str)
    find = Signal(str, int)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.expression = QComboBox()
        self.expression.setEditable(True)
        self.expression.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        self.expression.lineEdit().setPlaceholderText(
            "Display filter, e.g. att.opcode == 0x1B && hci.handle == 0x0200")
        self.expression.addItems(self._history())
        self.expression.setCurrentText("")
        apply = QPushButton("Apply")
        clear = QPushButton("Clear")
        self.status = QLabel()
        self.needle = QLineEdit()
        self.needle.setPlaceholderText("Find text or hex:0c 00")
        self.needle.setMaximumWidth(220)
        previous, following = QToolButton(), QToolButton()
        previous.setText("◀")
        following.setText("▶")
        layout = QHBoxLayout(self)
        layout.setContentsMargins(4, 2, 4, 2)
        for widget, stretch in ((self.expression, 1), (apply, 0), (clear, 0), (self.status, 0),
                                (self.needle, 0), (previous, 0), (following, 0)):
            layout.addWidget(widget, stretch)
        self.expression.lineEdit().returnPressed.connect(self.apply)
        self.expression.textActivated.connect(lambda _: self.apply())
        apply.clicked.connect(self.apply)
        clear.clicked.connect(self.clear)
        self.needle.returnPressed.connect(lambda: self.search(1))
        previous.clicked.connect(lambda: self.search(-1))
        following.clicked.connect(lambda: self.search(1))
        self._applied = ""

    @staticmethod
    def _settings():
        return QSettings("BTSnoopAnalyzer", "BTSnoopAnalyzer")

    def _history(self):
        value = self._settings().value(HISTORY_KEY, [])
        return [value] if isinstance(value, str) else list(value or [])

    def remember(self, text):
        history = [text] + [h for h in self._history() if h != text]
        self._settings().setValue(HISTORY_KEY, history[:HISTORY_SIZE])
        self.expression.clear()
        self.expression.addItems(history[:HISTORY_SIZE])
        self.expression.setCurrentText(text)

    def text(self):
        """The filter currently in force."""
        return self._applied

    def apply(self):
        text = self.expression.currentText().strip()
        previous, self._applied = self._applied, text
        self.applied.emit(text)
        if self.status.property("error"):
            self._applied = previous
        elif text and text != previous:
            self.remember(text)

    def clear(self):
        self.expression.setCurrentText("")
        self.apply()

    def reset(self):
        """Forget the filter without re-running it (the caller replaces the list)."""
        self._applied = ""
        self.expression.setCurrentText("")
        self.report("")

    def report(self, message, error=False):
        self.status.setProperty("error", error)
        self.status.setStyleSheet("color: #b00020" if error else "")
        self.status.setText(("⚠ " if error else "") + message)

    def search(self, step):
        self.find.emit(self.needle.text(), step)
