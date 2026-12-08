"""Table model over packet indices, with column definitions, sorting and text filtering."""
from dataclasses import dataclass
from typing import Callable

from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt

from ..core.timestamps import format_timestamp
from ..decoders import att, hci
from ..decoders.hci_names import event_name, opcode_name


@dataclass(frozen=True)
class Column:
    title: str
    width: int  # in characters
    key: Callable  # (capture, packet) -> sortable value
    text: Callable | None = None  # (capture, packet, options) -> str


class Options:
    local_time = False


def _direction(c, i):
    return "In" if c.received(i) else "Out"


def _connection_handle(c, i):
    number = c.analysis.connection[i]
    return c.analysis.tracker.connections[number].handle if number >= 0 else -1


def _handle(c, i, _=None):
    handle = _connection_handle(c, i)
    return f"0x{handle:04X}" if handle >= 0 else ""


NUMBER = Column("Packet", 7, lambda c, i: i, lambda c, i, o: str(i + 1))
TIMESTAMP = Column("Timestamp", 26, lambda c, i: c.reader.timestamps[i],
                   lambda c, i, o: format_timestamp(c.reader.timestamps[i], o.local_time))
RELATIVE = Column("Relative", 11, lambda c, i: c.reader.timestamps[i],
                  lambda c, i, o: f"{c.relative(i):.6f}")
DELTA = Column("Delta", 10, lambda c, i: c.delta(i), lambda c, i, o: f"{c.delta(i):.6f}")
DIRECTION = Column("Dir", 4, _direction)
TYPE = Column("HCI Type", 8, lambda c, i: hci.type_name(c.types[i]))
PROTOCOL = Column("Protocol", 11, lambda c, i: c.protocol(i))
HANDLE = Column("Handle", 7, _connection_handle, _handle)
SOURCE = Column("Source", 17, lambda c, i: c.endpoints(i)[0])
DESTINATION = Column("Destination", 17, lambda c, i: c.endpoints(i)[1])
LENGTH = Column("Length", 6, lambda c, i: c.reader.lengths[i])
INFO = Column("Information", 60, lambda c, i: c.info(i))
OPCODE = Column("Opcode", 7, lambda c, i: c.codes[i], lambda c, i, o: f"0x{c.codes[i]:04X}")
COMMAND_NAME = Column("Command", 46, lambda c, i: opcode_name(c.codes[i]))
EVENT_CODE = Column("Event", 7, lambda c, i: c.codes[i], lambda c, i, o: (
    f"0x3E/{c.codes[i] & 0xFF:02X}" if c.codes[i] > 0xFF else f"0x{c.codes[i]:02X}"))
EVENT_NAME = Column("Name", 58, lambda c, i: c.info(i), lambda c, i, o: c.info(i)
                    or event_name(c.codes[i]))
COUNT = Column("Count", 6, lambda c, i: len(c.by_code.get((c.types[i], c.codes[i]), ())))
PAYLOAD = Column("Bytes", 70, lambda c, i: c.data(i).hex(" "))

ATTRIBUTE = Column("Attribute", 9, lambda c, i: c.analysis.attribute[i], lambda c, i, o: (
    f"0x{c.analysis.attribute[i]:04X}" if c.analysis.attribute[i] >= 0 else ""))
UUID = Column("UUID / Role", 30, lambda c, i: c.analysis.attribute_label(i))
OPERATION = Column("Operation", 28, lambda c, i: att.opcode_name(c.analysis.opcode[i]))
VALUE_LENGTH = Column("Len", 4, lambda c, i: len(att.value_of(c.analysis.payload(i))))
VALUE = Column("Value", 62, lambda c, i: att.value_of(c.analysis.payload(i)).hex(" "))

ATT_COLUMNS = (NUMBER, TIMESTAMP, DIRECTION, HANDLE, OPERATION, ATTRIBUTE, UUID, VALUE_LENGTH,
               VALUE)
PACKET_COLUMNS = (NUMBER, TIMESTAMP, RELATIVE, DELTA, DIRECTION, TYPE, PROTOCOL, HANDLE,
                  SOURCE, DESTINATION, LENGTH, INFO)
COMMAND_COLUMNS = (NUMBER, TIMESTAMP, DIRECTION, OPCODE, COMMAND_NAME, COUNT)
EVENT_COLUMNS = (NUMBER, TIMESTAMP, DIRECTION, EVENT_CODE, EVENT_NAME, COUNT)
DATA_COLUMNS = (NUMBER, TIMESTAMP, DIRECTION, HANDLE, LENGTH, PAYLOAD)


class PacketTableModel(QAbstractTableModel):
    def __init__(self, options, parent=None):
        super().__init__(parent)
        self.options = options
        self.capture = None
        self.columns = PACKET_COLUMNS
        self._all = self._rows = range(0)
        self._needle = ""
        self._sort = None

    def set_packets(self, capture, packets, columns):
        self.beginResetModel()
        self.capture, self.columns = capture, columns
        self._all = packets
        self._needle, self._sort = "", None
        self._rows = packets
        self.endResetModel()

    def set_filter(self, needle: str):
        self._needle = needle.strip().lower()
        self._refresh()

    def sort(self, column, order=Qt.SortOrder.AscendingOrder):
        if column < 0:
            return
        self._sort = (column, order == Qt.SortOrder.DescendingOrder)
        self._refresh()

    def _refresh(self):
        if self.capture is None:
            return
        self.beginResetModel()
        rows = self._all
        if self._needle:
            rows = [i for i in rows if any(
                self._needle in self._text(column, i).lower() for column in self.columns)]
        if self._sort:
            column, reverse = self._sort
            key = self.columns[column].key
            rows = sorted(rows, key=lambda i: key(self.capture, i), reverse=reverse)
        self._rows = rows
        self.endResetModel()

    def _text(self, column, packet):
        if column.text:
            return column.text(self.capture, packet, self.options)
        return str(column.key(self.capture, packet))

    def packet(self, row: int) -> int:
        return self._rows[row]

    def row_of(self, packet: int) -> int:
        try:
            return self._rows.index(packet)
        except ValueError:
            return -1

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self._rows)

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.columns)

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if role != Qt.ItemDataRole.DisplayRole or not index.isValid():
            return None
        return self._text(self.columns[index.column()], self._rows[index.row()])

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return self.columns[section].title
        return None
