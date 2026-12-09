"""What the right panel shows for a tree node."""
from dataclasses import dataclass


@dataclass
class Listing:
    """Right panel shows plain text."""
    lines: list


@dataclass
class Rows:
    """Right panel shows a generic table; each row may point at a packet."""
    headers: tuple
    rows: list  # (packet index or None, cell, cell, ...)


@dataclass
class AudioSessions:
    """Right panel shows the voice sessions of one connection with playback."""
    connection: int


@dataclass
class Frames:
    """Right panel shows the voice frames of one session."""
    connection: int
    session: int


@dataclass
class FactDetail:
    """Right panel shows one identity fact above the decoded packet it came from."""
    fact: object
    changes: int = 1  # distinct values seen for this name


@dataclass
class Packets:
    """Right panel shows a packet table."""
    packets: object
    columns: tuple


def number(value):
    return f"0x{value:X} ({value})"


def pairs(rows):
    width = max((len(k) for k, _ in rows), default=0)
    return [f"{k:<{width}}  {v}" for k, v in rows]
