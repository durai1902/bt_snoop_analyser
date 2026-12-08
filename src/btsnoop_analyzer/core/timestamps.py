"""BTSnoop timestamps: signed 64-bit microseconds since midnight, 1 Jan, year 0."""
from datetime import datetime, timedelta, timezone

UNIX_EPOCH_DELTA_US = 0x00DCDDB30F2F8000
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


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
