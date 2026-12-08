from PySide6.QtCore import Qt
from PySide6.QtGui import QFontDatabase
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QHeaderView, QProgressDialog,
                               QTableView)


def mono_font():
    return QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)


class Table(QTableView):
    """Compact monospace table that stays fast for very large models."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFont(mono_font())
        self.setShowGrid(False)
        self.setWordWrap(False)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.verticalHeader().hide()
        # Fixed row height: measuring every row would be O(n)
        self.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        self.verticalHeader().setDefaultSectionSize(self.fontMetrics().height() + 4)
        self.horizontalHeader().setStretchLastSection(True)

    def set_columns(self, columns):
        for i, column in enumerate(columns):
            self.setColumnWidth(i, self.fontMetrics().horizontalAdvance("0" * column.width) + 12)


class Progress:
    """Modal progress for work done on the GUI thread; it keeps painting and can cancel.

    Appears only if the work takes more than half a second.
    """

    def __init__(self, parent, label):
        self.dialog = QProgressDialog(label, "Cancel", 0, 100, parent)
        self.dialog.setWindowModality(Qt.WindowModality.ApplicationModal)
        self.dialog.setMinimumDuration(500)
        self.dialog.setAutoClose(False)
        self.dialog.setAutoReset(False)

    def __call__(self, done, total) -> bool:
        self.dialog.setValue(done * 100 // max(total, 1))
        QApplication.processEvents()
        return not self.dialog.wasCanceled()

    def close(self):
        self.dialog.reset()
        self.dialog.hide()
        self.dialog.deleteLater()
