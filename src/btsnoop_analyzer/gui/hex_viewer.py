from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor, QGuiApplication, QTextCharFormat, QTextCursor
from PySide6.QtWidgets import QPlainTextEdit, QTextEdit

from .common import mono_font

WIDTH = 16
HEX_START = 6  # "0000  "
ASCII_START = HEX_START + WIDTH * 3 + 1


def dump(data: bytes) -> str:
    lines = []
    for offset in range(0, len(data), WIDTH):
        chunk = data[offset:offset + WIDTH]
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{offset:04x}  {chunk.hex(' '):<{WIDTH * 3 - 1}}  {text}")
    return "\n".join(lines)


def byte_at(line: int, column: int) -> int | None:
    if HEX_START <= column < HEX_START + WIDTH * 3 - 1:
        return line * WIDTH + (column - HEX_START) // 3
    if ASCII_START <= column < ASCII_START + WIDTH:
        return line * WIDTH + column - ASCII_START
    return None


class HexViewer(QPlainTextEdit):
    byte_clicked = Signal(int)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setReadOnly(True)
        self.setFont(mono_font())
        self.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self._data = b""
        self._range = (0, 0)

    def set_data(self, data: bytes):
        self._data, self._range = data, (0, 0)
        self.setPlainText(dump(data))
        self.setExtraSelections([])

    def highlight(self, offset: int, length: int):
        self._range = (offset, length)
        style = QTextCharFormat()
        style.setBackground(QColor("#2f5d9e"))
        style.setForeground(QColor("white"))
        selections = []
        end = min(offset + length, len(self._data))
        position = offset
        while position < end:
            line, first = divmod(position, WIDTH)
            count = min(WIDTH - first, end - position)
            for column, size in ((HEX_START + first * 3, count * 3 - 1), (ASCII_START + first, count)):
                cursor = QTextCursor(self.document().findBlockByNumber(line))
                cursor.movePosition(QTextCursor.MoveOperation.Right,
                                    QTextCursor.MoveMode.MoveAnchor, column)
                cursor.movePosition(QTextCursor.MoveOperation.Right,
                                    QTextCursor.MoveMode.KeepAnchor, size)
                selection = QTextEdit.ExtraSelection()
                selection.cursor, selection.format = cursor, style
                selections.append(selection)
            position += count
        self.setExtraSelections(selections)

    def mouseReleaseEvent(self, event):
        super().mouseReleaseEvent(event)
        if event.button() == Qt.MouseButton.LeftButton and not self.textCursor().hasSelection():
            cursor = self.cursorForPosition(event.position().toPoint())
            offset = byte_at(cursor.blockNumber(), cursor.positionInBlock())
            if offset is not None and offset < len(self._data):
                self.byte_clicked.emit(offset)

    def contextMenuEvent(self, event):
        menu = self.createStandardContextMenu()
        menu.addSeparator()
        offset, length = self._range
        selected = self._data[offset:offset + length]
        clipboard = QGuiApplication.clipboard()
        action = menu.addAction("Copy highlighted bytes", lambda: clipboard.setText(selected.hex(" ")))
        action.setEnabled(bool(selected))
        menu.addAction("Copy all packet bytes", lambda: clipboard.setText(self._data.hex(" ")))
        menu.exec(event.globalPos())
