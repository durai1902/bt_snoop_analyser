"""Decoded-field tree shared by the protocol view, hex highlighting and exports."""
from dataclasses import dataclass, field


@dataclass
class Field:
    name: str
    value: str
    offset: int  # within the packet record data
    length: int
    description: str = ""
    sensitive: bool = False  # key material, to be masked on export
    children: list["Field"] = field(default_factory=list)
    reassembled: bool = False  # offsets refer to Decoded.reassembled, not the record


@dataclass
class Decoded:
    fields: list[Field]
    errors: list[str]
    reassembled: bytes = b""  # L2CAP PDU rebuilt from several ACL packets


class Truncated(Exception):
    pass


def flatten(fields):
    for f in fields:
        yield f
        yield from flatten(f.children)


class Cursor:
    def __init__(self, data: bytes, pos: int = 0, end: int | None = None):
        self.data = data
        self.pos = pos
        self.end = len(data) if end is None else end

    @property
    def remaining(self):
        return self.end - self.pos

    def take(self, n: int) -> tuple[int, bytes]:
        if n > self.remaining:
            raise Truncated(f"Need {n} bytes at offset {self.pos}, {self.remaining} left")
        start = self.pos
        self.pos += n
        return start, self.data[start:self.pos]
