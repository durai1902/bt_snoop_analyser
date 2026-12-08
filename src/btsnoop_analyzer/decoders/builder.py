"""Small helper that turns little-endian reads into Field entries."""
from .field import Cursor, Field


def address(raw: bytes) -> str:
    return ":".join(f"{b:02X}" for b in reversed(raw))


class Builder:
    def __init__(self, data: bytes, pos: int = 0, end: int | None = None):
        self.cursor = Cursor(data, pos, end)
        self.fields: list[Field] = []

    @property
    def remaining(self):
        return self.cursor.remaining

    def add(self, name, text, offset, length, description="", sensitive=False):
        self.fields.append(Field(name, text, offset, length, description, sensitive))

    def uint(self, name, size=2, fmt=None, description=""):
        offset, raw = self.cursor.take(size)
        number = int.from_bytes(raw, "little")
        text = fmt(number) if fmt else f"{number} (0x{number:0{size * 2}X})"
        self.add(name, text, offset, size, description)
        return number

    def handle(self, name="Attribute Handle"):
        return self.uint(name, 2, lambda n: f"0x{n:04X}")

    def raw(self, name, size=None, sensitive=False, description=""):
        offset, raw = self.cursor.take(self.remaining if size is None else size)
        self.add(name, raw.hex(" "), offset, len(raw), description, sensitive)
        return raw

    def addr(self, name):
        offset, raw = self.cursor.take(6)
        self.add(name, address(raw), offset, 6)
        return address(raw)
