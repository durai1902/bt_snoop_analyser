"""Sortable model for summary tables (events, transactions, attributes)."""
from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt


class RowsModel(QAbstractTableModel):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.headers, self._rows = (), []

    def set_rows(self, content):
        self.beginResetModel()
        self.headers, self._rows = content.headers, list(content.rows)
        self.endResetModel()

    def sort(self, column, order=Qt.SortOrder.AscendingOrder):
        if column < 0:
            return

        def key(row):  # numbers first, in numeric order
            value = row[column + 1]
            return (0, value, "") if isinstance(value, (int, float)) else (1, 0, str(value or ""))

        self.beginResetModel()
        self._rows.sort(key=key, reverse=order == Qt.SortOrder.DescendingOrder)
        self.endResetModel()

    def packet(self, row):
        return self._rows[row][0]

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self._rows)

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.headers)

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if role != Qt.ItemDataRole.DisplayRole or not index.isValid():
            return None
        value = self._rows[index.row()][index.column() + 1]
        return "" if value is None else str(value)

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return self.headers[section]
        return None
