"""BTSnoop timestamps: signed 64-bit microseconds since midnight, 1 Jan, year 0."""
from array import array
from datetime import datetime, timedelta, timezone

UNIX_EPOCH_DELTA_US = 0x00DCDDB30F2F8000
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


YEAR_2200_US = UNIX_EPOCH_DELTA_US + 7_258_118_400 * 1_000_000
MAX_FORWARD_US = 86_400 * 1_000_000  # a longer silence is taken as the clock being set
MAX_BACKWARD_US = 60 * 1_000_000


def is_valid(ts: int) -> bool:
    """False for zeroed or garbage records: no Bluetooth log predates 1970."""
    return UNIX_EPOCH_DELTA_US <= ts < YEAR_2200_US


class Timeline:
    """Microseconds since the first record, immune to bad values and clock changes.

    Records with an invalid timestamp take the time of the one before. A step of
    more than a day forward, or a minute back, adds no elapsed time.
    """

    def __init__(self):
        self.elapsed = array("q")
        self.invalid: list[int] = []
        self.jumps: list[tuple[int, int]] = []  # (packet, step in microseconds)
        self._last = None

    def add(self, ts: int):
        i = len(self.elapsed)
        total = self.elapsed[-1] if i else 0
        if not is_valid(ts):
            self.invalid.append(i)
        else:
            if self._last is not None:
                step = ts - self._last
                if -MAX_BACKWARD_US <= step <= MAX_FORWARD_US:
                    total += step
                else:
                    self.jumps.append((i, step))
            self._last = ts
        self.elapsed.append(total)


def to_datetime(ts: int, local: bool = False) -> datetime | None:
    """Return None for values outside the representable range (corrupt records)."""
    try:
        value = _EPOCH + timedelta(microseconds=ts - UNIX_EPOCH_DELTA_US)
        return value.astimezone() if local else value
    except (OverflowError, ValueError, OSError):
        return None


def format_timestamp(ts: int, local: bool = False) -> str:
    value = to_datetime(ts, local)
    return value.strftime("%Y-%m-%d %H:%M:%S.%f") if value else f"invalid ({ts})"
