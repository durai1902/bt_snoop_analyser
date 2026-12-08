"""GATT attribute databases and request/response correlation.

Each side of a connection can be a GATT server with its own handle space, so
everything is keyed by (connection number, server), server being "peer" or "local".
"""
from array import array
from collections import defaultdict
from dataclasses import dataclass, field

from ..decoders import att
from ..decoders.uuids import uuid_name, uuid_text

CLIENT_PDUS = {*att.REQUESTS, 0x52, 0xD2} - {0x1D}  # sent by the client


def u16(data, offset):
    return int.from_bytes(data[offset:offset + 2], "little")


@dataclass
class Attribute:
    handle: int
    uuid: str = ""  # attribute type, or characteristic UUID for a value handle
    kind: str = ""  # service, characteristic, value, descriptor
    properties: int | None = None
    end: int | None = None  # services: last handle
    value_handle: int | None = None  # characteristic declarations


@dataclass
class Transaction:
    connection: int
    server: str
    request: int  # packet index
    opcode: int
    handle: int
    response: int | None = None
    delay: float | None = None
    error: str = ""


@dataclass
class Database:
    attributes: dict = field(default_factory=dict)
    operations: dict = field(default_factory=lambda: defaultdict(lambda: array("L")))  # handle
    values: dict = field(default_factory=dict)  # handle -> last value read
    inherited: dict = field(default_factory=dict)  # attributes from an earlier connection
    inherited_from: int | None = None  # its Connection.number

    def attribute(self, handle):
        return self.attributes.setdefault(handle, Attribute(handle))

    def of_kind(self, kind):
        return [a for _, a in sorted(self.attributes.items()) if a.kind == kind]

    def resolve(self, handle) -> tuple[str, bool]:
        """(UUID or "", whether it was carried over from an earlier connection)."""
        for source, carried in ((self.attributes, False), (self.inherited, True)):
            a = source.get(handle)
            if a and a.uuid:
                return a.uuid, carried
        return "", False

    def label(self, handle) -> str:
        """Name for a handle, or "" when discovery was not captured."""
        uuid, carried = self.resolve(handle)
        if not uuid:
            return ""
        return (uuid_name(uuid) or uuid) + (" (carried over)" if carried else "")

    @property
    def discovered(self) -> bool:
        return any(a.kind in ("service", "characteristic") for a in self.attributes.values())


class GattAnalyzer:
    def __init__(self):
        self.databases: dict[tuple, Database] = defaultdict(Database)
        self.transactions: list[Transaction] = []
        self.orphans: list[int] = []  # responses with no matching request
        self.overlaps: list[tuple] = []  # (earlier request, new request, connection)
        self._pending: dict[tuple, tuple] = {}  # (conn, server, is indication) -> (txn, pdu)

    def feed(self, i, connection, received, timestamp, pdu):
        """Process one ATT PDU. Returns (server, attribute handle or -1)."""
        opcode = pdu[0]
        from_client = opcode in CLIENT_PDUS or opcode == 0x1E
        server = "peer" if from_client != received else "local"
        db = self.databases[connection.number, server]
        handle = att.handle_of(pdu)
        channel = (connection.number, server, opcode in (0x1D, 0x1E))
        if opcode in att.REQUESTS:
            if channel in self._pending:
                self.overlaps.append((self._pending[channel][0].request, i, connection.number))
            txn = Transaction(connection.number, server, i, opcode, handle)
            self.transactions.append(txn)
            self._pending[channel] = (txn, pdu, timestamp)
        elif opcode == 0x01 or opcode in att.REQUESTS.values():
            pending = self._pending.get(channel)
            expected = pending and (att.REQUESTS[pending[0].opcode] == opcode
                                    or (opcode == 0x01 and len(pdu) > 1
                                        and pdu[1] == pending[0].opcode))
            if not expected:
                self.orphans.append(i)
            else:
                del self._pending[channel]
                txn, request, started = pending
                txn.response, txn.delay = i, (timestamp - started) / 1e6
                if handle < 0:
                    handle = txn.handle
                if opcode == 0x01 and len(pdu) >= 5:
                    txn.error = att.error_name(pdu[4])
                else:
                    self._learn(db, connection, request, pdu)
        if handle >= 0:
            db.operations[handle].append(i)
        return server, handle

    def _learn(self, db, connection, request, response):
        opcode = response[0]
        if opcode == 0x03 and len(request) >= 3 and len(response) >= 3:
            connection.mtu = max(23, min(u16(request, 1), u16(response, 1)))
        elif opcode == 0x11 and len(response) > 2 and response[1] in (6, 20):
            for e in _entries(response):
                a = db.attribute(u16(e, 0))
                a.kind, a.end, a.uuid = "service", u16(e, 2), uuid_text(e[4:])
        elif opcode == 0x07 and len(request) >= 9 and request[5:7] == b"\x00\x28":
            for offset in range(1, len(response) - 3, 4):
                a = db.attribute(u16(response, offset))
                a.kind, a.end = "service", u16(response, offset + 2)
                a.uuid = uuid_text(request[7:])
        elif opcode == 0x09 and len(request) in (7, 21) and len(response) > 2 and response[1] >= 2:
            requested = uuid_text(request[5:])
            for e in _entries(response):
                if requested == "0x2803" and len(e) in (7, 21):
                    declaration = db.attribute(u16(e, 0))
                    declaration.kind, declaration.properties = "characteristic", e[2]
                    declaration.value_handle, declaration.uuid = u16(e, 3), uuid_text(e[5:])
                    value = db.attribute(declaration.value_handle)
                    value.kind, value.uuid = "value", declaration.uuid
                    value.properties = e[2]
                elif requested not in ("0x2802", "0x2803"):
                    a = db.attribute(u16(e, 0))
                    a.uuid, a.kind = requested, a.kind or "value"
                    db.values[a.handle] = bytes(e[2:])
        elif opcode == 0x05 and len(response) > 2:
            size = 4 if response[1] == 1 else 18
            for offset in range(2, len(response) - size + 1, size):
                a = db.attribute(u16(response, offset))
                if not a.kind:
                    a.uuid = uuid_text(response[offset + 2:offset + size])
                    if a.uuid.startswith("0x29"):
                        a.kind = "descriptor"
        elif opcode == 0x0B and len(request) >= 3:
            db.values[u16(request, 1)] = bytes(response[1:])

    def carry_over(self, connections, repaired):
        """Let a bonded peer's later connections use the names discovered earlier.

        A bonded client may cache a server's database, so it need not discover
        again. Names are not carried across a new pairing, or when the server
        indicates Service Changed. `repaired` holds connection numbers that paired.
        """
        known = {}  # (peer, server) -> (connection number, attributes)
        for connection in connections:
            if not connection.peer:
                continue
            for server in ("peer", "local"):
                key = (connection.peer, server)
                if connection.number in repaired:
                    known.pop(key, None)
                db = self.databases.get((connection.number, server))
                if db is None:
                    continue
                if db.discovered:
                    if connection.encrypted:
                        known[key] = (connection.number, db.attributes)
                    else:
                        known.pop(key, None)
                elif key in known:
                    source, attributes = known[key]
                    if self._service_changed(connection.number, server, attributes):
                        del known[key]
                    else:
                        db.inherited, db.inherited_from = attributes, source

    def _service_changed(self, number, server, attributes):
        handles = {h for h, a in attributes.items() if a.uuid == "0x2A05"}
        return any(t.connection == number and t.server == server and t.opcode == 0x1D
                   and t.handle in handles for t in self.transactions)

    def disconnected(self, number):
        for key in [k for k in self._pending if k[0] == number]:
            del self._pending[key]


def _entries(response):
    size = response[1]
    for offset in range(2, len(response) - size + 1, size):
        yield response[offset:offset + size]
