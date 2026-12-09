"""Display filter: a small recursive-descent parser evaluated as NumPy masks (no eval).

Each node is a function (candidates mask) -> matching mask, so that expensive text
tests only run on packets that earlier cheap terms have not already ruled out.
"""
import operator
import re

import numpy as np

from ..analysis import session
from ..core.timestamps import to_datetime
from ..decoders import hci
from ..profiles import atvv_frames

OPERATORS = {"==": operator.eq, "!=": operator.ne, "<": operator.lt, "<=": operator.le,
             ">": operator.gt, ">=": operator.ge}
_TOKEN = re.compile(r"""\s*(?:(?P<op>==|!=|<=|>=|<|>|&&|\|\||!|\(|\))|"(?P<string>[^"]*)"
    |(?P<word>[^\s()!<>=&|"]+))""", re.VERBOSE)
MAX_DEPTH = 50


class FilterError(ValueError):
    pass


def tokenize(text):
    tokens, position = [], 0
    text = text.rstrip()
    while position < len(text):
        match = _TOKEN.match(text, position)
        if not match:
            raise FilterError(f"Cannot read '{text[position:].strip()}'")
        kind = match.lastgroup
        tokens.append((kind, match.group(kind)))
        position = match.end()
    return tokens


class Context:
    """Per-capture columns as NumPy arrays."""

    tick = None  # optional callback(done, total) for the slow per-packet tests

    def __init__(self, capture):
        self.capture = capture
        a = capture.analysis
        self.size = len(capture)

        def column(values):
            return np.asarray(values, dtype=np.int64)

        self.types = column(capture.types)
        self.codes = column(capture.codes)
        self.cid = column(a.cid)
        self.kind = column(a.kind)
        self.opcode = column(a.opcode)
        self.attribute = column(a.attribute)
        self.connection = column(a.connection)
        self.received = column(capture.reader.flags) & 1
        self.lengths = column(capture.reader.lengths)
        stamps = column(capture.reader.timestamps)
        self.stamps = stamps
        self.relative = column(capture.timeline.elapsed) / 1e6
        handles = np.array([c.handle for c in a.tracker.connections] + [-1], dtype=np.int64)
        self.handle = handles[self.connection]  # connection -1 picks the sentinel


def _device_number(name):
    """Identity number of the peer of each connection (the newest value), as a column."""
    def select(c):
        tracker = c.capture.analysis.tracker
        values = np.full(len(tracker.connections) + 1, -1, dtype=np.int64)  # last: no connection
        for connection in tracker.connections:
            device = tracker.devices.get(connection.peer)
            for group in ("PnP ID", "EIR Device ID"):
                fact = device.identity.latest(name, group) if device else None
                if fact is not None and fact.number is not None:
                    values[connection.number] = fact.number
                    break
        found = values[c.connection]
        return found, found >= 0
    return _numeric(select)


VOICE_STATUS = ("ok", "truncated", "missing", "orphan", "oversized", "bad_header",
                "inconsistent", "stall")


def _voice_columns(ctx):
    """(seq, piece, pieces in frame, status bits) per packet, from the frame reports."""
    if getattr(ctx, "_voice", None) is None:
        seq, piece, count = (np.full(ctx.size, -1, dtype=np.int64) for _ in range(3))
        bits = np.zeros(ctx.size, dtype=np.int64)
        bit = {name: 1 << n for n, name in enumerate(VOICE_STATUS)}
        for *_, report in atvv_frames.reports(ctx.capture):
            for frame in report.frames:
                packets = np.asarray(frame.packets, dtype=np.int64)
                if frame.seq is not None:
                    seq[packets] = frame.seq
                piece[packets] = np.arange(1, len(packets) + 1)
                count[packets] = len(packets)
                status = bit[frame.status]
                if frame.inconsistent:
                    status = (status & ~bit["ok"]) | bit["inconsistent"]
                if frame.stalled:
                    status |= bit["stall"]
                bits[packets] |= status
                if frame.gap:
                    bits[packets[0]] |= bit["missing"]  # the header that follows the gap
        ctx._voice = seq, piece, count, bits
    return ctx._voice


def _voice_field(n):
    def select(c):
        values = _voice_columns(c)[n]
        return values, values >= 0
    return _numeric(select)


def _voice_status(value):
    name = value.lower()
    if name not in VOICE_STATUS:
        raise FilterError(f"atvv.status is one of: {', '.join(VOICE_STATUS)}")

    def select(c):
        _, piece, _, bits = _voice_columns(c)
        return (bits & (1 << VOICE_STATUS.index(name))) != 0, piece >= 0
    return select


def _each(ctx, candidates):
    packets = np.flatnonzero(candidates).tolist()
    for n, i in enumerate(packets):
        if ctx.tick and n % 2000 == 0:
            ctx.tick(n, len(packets))
        yield i


def _number(text):
    try:
        return int(text, 0)
    except ValueError:
        try:
            return float(text)
        except ValueError:
            raise FilterError(f"'{text}' is not a number") from None


def _numeric(select):
    """select(ctx) -> (values, present mask)."""
    def build(op, value):
        if op not in OPERATORS:
            raise FilterError("'contains' does not apply to a numeric field")
        wanted = _number(value)

        def run(ctx, candidates):
            values, present = select(ctx)
            return candidates & present & OPERATORS[op](values, wanted)
        return run
    return build


def _where(name, condition):
    return _numeric(lambda c: (getattr(c, name), condition(c)))


def _text(get, ordered=False):
    """get(ctx, packet) -> str; evaluated packet by packet."""
    def build(op, value):
        wanted = value.lower()
        if op == "contains":
            test = lambda text: wanted in text  # noqa: E731
        elif op in ("==", "!="):
            test = lambda text: OPERATORS[op](text, wanted)  # noqa: E731
        else:
            raise FilterError(f"'{op}' does not apply to a text field")

        def run(ctx, candidates):
            result = np.zeros(ctx.size, dtype=bool)
            for i in _each(ctx, candidates):
                text = get(ctx, i).lower()
                if text and test(text):
                    result[i] = True
            return result
        return run
    return build


def _equality(build_mask):
    """For categorical fields: build_mask(value) -> (ctx -> (matches, present))."""
    def build(op, value):
        if op not in ("==", "!="):
            raise FilterError(f"Only == and != apply to '{value}'")
        select = build_mask(value)

        def run(ctx, candidates):
            matches, present = select(ctx)
            return candidates & present & (matches if op == "==" else ~matches)
        return run
    return build


def _hci_type(value):
    names = {name.lower(): number for number, name in hci.TYPE_NAMES.items()}
    wanted = names.get(value.lower())
    if wanted is None:
        wanted = _number(value)
    return lambda c: (c.types == wanted, np.ones(c.size, dtype=bool))


def _direction(value):
    if value.lower() not in ("in", "out"):
        raise FilterError("direction is 'in' or 'out'")
    wanted = 1 if value.lower() == "in" else 0
    return lambda c: (c.received == wanted, np.ones(c.size, dtype=bool))


def _address(value):
    address = value.upper()
    if not re.fullmatch(r"([0-9A-F]{2}:){5}[0-9A-F]{2}", address):
        raise FilterError(f"'{value}' is not a device address")

    def select(c):
        tracker = c.capture.analysis.tracker
        present = c.connection >= 0
        if tracker.local and tracker.local.address == address:
            return present.copy(), present
        numbers = [n.number for n in tracker.connections if n.peer == address]
        return np.isin(c.connection, numbers), present
    return select


def _protocol_mask(name):
    name = name.upper()

    def mask(c):
        if name == "HCI":
            return c.kind == session.NO_PDU
        if name == "L2CAP":
            return c.kind != session.NO_PDU
        if name in ("ATT", "GATT"):
            return c.kind == session.ATT
        if name == "SMP":
            return c.kind == session.SMP
        channels = c.capture.analysis.channels
        result = np.zeros(c.size, dtype=bool)
        for key, protocol in channels.items():
            if len(key) == 2 and protocol.upper() == name:
                result |= (c.kind == session.OTHER) & (c.connection == key[0]) & (c.cid == key[1])
        return result
    return mask


def _protocol(value):
    mask = _protocol_mask(value)
    return lambda c: (mask(c), np.ones(c.size, dtype=bool))


def _time(op, value):
    if op not in OPERATORS:
        raise FilterError("'contains' does not apply to frame.time")
    match = re.fullmatch(r"(?:(\d{4}-\d\d-\d\d)[ T])?(\d\d):(\d\d)(?::(\d\d(?:\.\d+)?))?", value)
    if not match:
        raise FilterError('frame.time looks like "14:31:00" or "2026-08-26 14:31:00"')
    date, hours, minutes, seconds = match.groups()
    wanted = (int(hours) * 3600 + int(minutes) * 60 + float(seconds or 0)) * 1e6

    def run(ctx, candidates):
        if not ctx.size:
            return candidates
        valid = ctx.capture.valid_range()
        if valid is None:
            raise FilterError("The capture timestamps are not valid dates")
        start = ctx.stamps[valid[0]]
        first = to_datetime(int(start))
        midnight = first.replace(hour=0, minute=0, second=0, microsecond=0)
        if date:
            try:
                midnight = midnight.replace(*map(int, date.split("-")))
            except ValueError:
                raise FilterError(f"'{date}' is not a date") from None
        # work in capture timestamp units so that no precision is lost
        since = (first - midnight).total_seconds() * 1e6
        usable = np.ones(ctx.size, dtype=bool)
        usable[ctx.capture.timeline.invalid] = False
        times = np.where(usable, ctx.stamps - start, 0) + round(since)
        return candidates & usable & OPERATORS[op](times, round(wanted))
    return run


def _data(op, value):
    if op != "contains":
        raise FilterError("data supports only 'contains'")
    try:
        wanted = bytes.fromhex(value.replace(":", " "))
    except ValueError:
        raise FilterError(f"'{value}' is not a hex byte string") from None

    def run(ctx, candidates):
        result = np.zeros(ctx.size, dtype=bool)
        for i in _each(ctx, candidates):
            result[i] = wanted in ctx.capture.data(i)
        return result
    return run


FIELDS = {
    "hci.type": _equality(_hci_type),
    "hci.opcode": _where("codes", lambda c: (c.types == hci.COMMAND) & (c.codes >= 0)),
    "hci.event": _numeric(lambda c: (np.where(c.codes > 0xFF, 0x3E, c.codes),
                                     (c.types == hci.EVENT) & (c.codes >= 0))),
    "hci.le_subevent": _numeric(lambda c: (c.codes & 0xFF,
                                           (c.types == hci.EVENT) & (c.codes > 0xFF))),
    "hci.handle": _where("handle", lambda c: c.handle >= 0),
    "l2cap.cid": _where("cid", lambda c: c.cid >= 0),
    "att.opcode": _where("opcode", lambda c: (c.kind == session.ATT) & (c.opcode >= 0)),
    "att.handle": _where("attribute", lambda c: c.attribute >= 0),
    "att.uuid": _text(lambda c, i: c.capture.analysis.attribute_label(i)),
    "smp.code": _where("opcode", lambda c: (c.kind == session.SMP) & (c.opcode >= 0)),
    "device.address": _equality(_address),
    "device.vendor_id": _device_number("vendor ID"),
    "device.product_id": _device_number("product ID"),
    "protocol": _equality(_protocol),
    "direction": _equality(_direction),
    "frame.number": _numeric(lambda c: (np.arange(1, c.size + 1), np.ones(c.size, dtype=bool))),
    "frame.len": _where("lengths", lambda c: np.ones(c.size, dtype=bool)),
    "frame.time_relative": _where("relative", lambda c: np.ones(c.size, dtype=bool)),
    "frame.time": _time,
    "info": _text(lambda c, i: c.capture.info(i)),
    "data": _data,
    "atvv.seq": _voice_field(0),
    "atvv.piece": _voice_field(1),
    "atvv.frame_pieces": _voice_field(2),
    "atvv.status": _equality(_voice_status),
}
BARE_PROTOCOLS = ("hci", "l2cap", "att", "gatt", "smp", "sdp", "rfcomm", "avdtp", "avctp")


class _Parser:
    def __init__(self, tokens):
        self.tokens, self.position, self.depth = tokens, 0, 0

    def peek(self):
        return self.tokens[self.position] if self.position < len(self.tokens) else (None, None)

    def take(self):
        token = self.peek()
        self.position += 1
        return token

    def accept(self, symbol, word):
        kind, value = self.peek()
        if (kind == "op" and value == symbol) or (kind == "word" and value.lower() == word):
            self.position += 1
            return True
        return False

    def expression(self):
        node = self.conjunction()
        while self.accept("||", "or"):
            node = _or(node, self.conjunction())
        return node

    def conjunction(self):
        node = self.unary()
        while self.accept("&&", "and"):
            node = _and(node, self.unary())
        return node

    def unary(self):
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise FilterError("Expression is nested too deeply")
        try:
            if self.accept("!", "not"):
                return _not(self.unary())
            if self.accept("(", None):
                node = self.expression()
                if not self.accept(")", None):
                    raise FilterError("Missing ')'")
                return node
            return self.comparison()
        finally:
            self.depth -= 1

    def comparison(self):
        kind, name = self.take()
        if kind != "word":
            raise FilterError(f"Expected a field name, found '{name or 'end of filter'}'")
        name = name.lower()
        next_kind, op = self.peek()
        if (next_kind == "op" and op in OPERATORS) or (op or "").lower() == "contains":
            self.position += 1
            value_kind, value = self.take()
            if value_kind not in ("word", "string"):
                raise FilterError(f"Missing value after '{name} {op}'")
            if name not in FIELDS:
                raise FilterError(f"Unknown field '{name}'")
            return FIELDS[name](op.lower(), value)
        if name in BARE_PROTOCOLS:
            return FIELDS["protocol"]("==", name)
        raise FilterError(f"Unknown protocol or incomplete comparison '{name}'")


def _and(a, b):
    return lambda ctx, mask: b(ctx, a(ctx, mask))


def _or(a, b):
    def run(ctx, mask):
        first = a(ctx, mask)
        return first | b(ctx, mask & ~first)
    return run


def _not(a):
    return lambda ctx, mask: mask & ~a(ctx, mask)


def compile_filter(text):
    """Return a function(context) -> boolean mask. Raises FilterError."""
    tokens = tokenize(text)
    if not tokens:
        return lambda ctx: np.ones(ctx.size, dtype=bool)
    parser = _Parser(tokens)
    node = parser.expression()
    if parser.position < len(tokens):
        raise FilterError(f"Unexpected '{parser.peek()[1]}'")
    return lambda ctx: node(ctx, np.ones(ctx.size, dtype=bool))
