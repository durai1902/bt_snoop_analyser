"""Memory-mapped BTSnoop container reader. Knows nothing about HCI contents."""
import mmap
import struct
from array import array
from dataclasses import dataclass
from pathlib import Path

MAGIC = b"btsnoop\x00"
FILE_HEADER = struct.Struct(">8sII")
RECORD_HEADER = struct.Struct(">IIIIq")
DATALINK_H1 = 1001
DATALINK_H4 = 1002
DATALINK_NAMES = {DATALINK_H1: "HCI un-encapsulated (H1)", DATALINK_H4: "HCI UART (H4)"}
PROGRESS_STEP = 5000


class BtsnoopError(Exception):
    """The file cannot be read as a supported BTSnoop capture."""


class Cancelled(Exception):
    pass


@dataclass(frozen=True)
class RecordError:
    record: int  # 1-based
    offset: int
    message: str


class BtsnoopReader:
    def __init__(self, path, progress=None, cancelled=None):
        self.path = Path(path)
        self._file = open(self.path, "rb")
        self._map = None
        try:
            self.size = self._file.seek(0, 2)
            if self.size < FILE_HEADER.size:
                raise BtsnoopError("File is shorter than the BTSnoop header")
            self._map = mmap.mmap(self._file.fileno(), 0, access=mmap.ACCESS_READ)
            magic, self.version, self.datalink = FILE_HEADER.unpack_from(self._map, 0)
            if magic != MAGIC:
                raise BtsnoopError("Not a BTSnoop file (bad magic)")
            if self.version != 1:
                raise BtsnoopError(f"Unsupported BTSnoop version {self.version}")
            if self.datalink not in DATALINK_NAMES:
                raise BtsnoopError(f"Unsupported datalink type {self.datalink}")
            self.offsets = array("Q")  # of the record header
            self.original_lengths = array("L")
            self.lengths = array("L")  # bytes actually present
            self.flags = array("L")
            self.drops = array("L")
            self.timestamps = array("q")
            self.errors: list[RecordError] = []
            self._scan(progress, cancelled)
        except BaseException:
            self.close()
            raise

    def _scan(self, progress, cancelled):
        offset, number = FILE_HEADER.size, 0
        while offset < self.size:
            number += 1
            if offset + RECORD_HEADER.size > self.size:
                self.errors.append(RecordError(number, offset, "Truncated record header"))
                break
            original, included, flags, drops, ts = RECORD_HEADER.unpack_from(self._map, offset)
            available = self.size - offset - RECORD_HEADER.size
            if included > available:
                self.errors.append(RecordError(
                    number, offset, f"Truncated record: {included} bytes declared, {available} present"))
            elif included > original:
                self.errors.append(RecordError(
                    number, offset, f"Included length {included} exceeds original length {original}"))
            self.offsets.append(offset)
            self.original_lengths.append(original)
            self.lengths.append(min(included, available))
            self.flags.append(flags)
            self.drops.append(drops)
            self.timestamps.append(ts)
            offset += RECORD_HEADER.size + included
            if number % PROGRESS_STEP == 0:
                if cancelled and cancelled():
                    raise Cancelled
                if progress:
                    progress(min(offset, self.size), self.size)

    def __len__(self):
        return len(self.offsets)

    def data(self, i: int) -> bytes:
        start = self.offsets[i] + RECORD_HEADER.size
        return self._map[start:start + self.lengths[i]]

    def close(self):
        if self._map is not None:
            self._map.close()
            self._map = None
        self._file.close()
