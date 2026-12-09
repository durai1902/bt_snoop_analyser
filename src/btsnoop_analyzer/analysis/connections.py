"""Connection and device tracking from HCI commands and events."""
from collections import Counter
from dataclasses import dataclass, field

from ..decoders import hci
from ..decoders import hci_params as P
from ..decoders.builder import address
from ..decoders.hci_names import COMPANIES, error_name, opcode_name
from .identity import (Fact, Identity, ad_structures, advertising_facts, eir_device_id,
                       pnp_values, version_name)

def company(number: int) -> str:
    return f"0x{number:04X} {COMPANIES.get(number, '')}".strip()


def u16(data, offset):
    return int.from_bytes(data[offset:offset + 2], "little")


@dataclass
class Event:
    packet: int
    category: str  # Connection, Disconnection, Pairing, Authentication, Encryption, GATT Events
    text: str


@dataclass
class Device:
    address: str
    local: bool = False
    address_type: str = ""
    name: str = ""
    properties: dict = field(default_factory=dict)
    connections: list = field(default_factory=list)
    advertising_reports: int = 0
    identity: Identity = field(default_factory=Identity)


@dataclass
class Connection:
    number: int  # unique instance; handles are reused
    handle: int
    link: str = "ACL"
    peer: str = ""
    role: str = ""
    start: int | None = None  # None: established before the capture began
    end: int | None = None  # None: still open at the end of the capture
    reason: str = ""
    reason_code: int | None = None
    timing: list = field(default_factory=list)  # (packet, interval ms, latency, timeout ms)
    encrypted: bool | None = None
    mtu: int | None = None
    parameters: list = field(default_factory=list)  # (packet, text)
    events: list = field(default_factory=list)
    packets: list = field(default_factory=list)
    bytes_in: int = 0
    bytes_out: int = 0



def _handle_offset(layout):
    offset = 0
    for name, size, kind in layout:
        if kind == "handle":
            return offset
        offset += size
    return None


_COMMAND_HANDLES = {k: o for k, v in P.COMMANDS.items() if (o := _handle_offset(v)) is not None}
_EVENT_HANDLES = {k: o for k, v in P.EVENTS.items() if (o := _handle_offset(v)) is not None}
_LE_HANDLES = {k: o for k, v in P.LE_EVENTS.items() if (o := _handle_offset(v)) is not None}


def _timing_values(p, offset):
    return u16(p, offset) * 1.25, u16(p, offset + 2), u16(p, offset + 4) * 10


def _timing(p, offset):
    return (f"interval {u16(p, offset) * 1.25:g} ms, latency {u16(p, offset + 2)}, "
            f"timeout {u16(p, offset + 4) * 10} ms")


class ConnectionTracker:
    def __init__(self):
        self.connections: list[Connection] = []
        self.active: dict[int, Connection] = {}
        self.devices: dict[str, Device] = {}
        self.local: Device | None = None
        self.events: list[Event] = []
        self.failed: list[Event] = []
        self._local_name = ""
        self.extended_reports = 0  # LE Extended Advertising Reports seen, whatever the address
        self._local_version: list[Fact] | None = None
        self._unattributed: dict[int, list[Fact]] = {}  # facts of links whose peer is unknown
        self._cancelling = False  # the host asked to cancel a pending connection

    def device(self, addr, local=False):
        entry = self.devices.get(addr)
        if entry is None:
            entry = self.devices[addr] = Device(addr, local)
        return entry

    def add_fact(self, connection, fact):
        """Attribute a fact to the peer of a connection, or hold it until the peer is known."""
        fact.connection = connection.number
        if connection.peer:
            self.device(connection.peer).identity.add(fact)
        else:
            self._unattributed.setdefault(connection.number, []).append(fact)

    def flush_facts(self):
        for number in list(self._unattributed):
            peer = self.connections[number].peer
            if peer:
                for fact in self._unattributed.pop(number):
                    self.device(peer).identity.add(fact)

    def log(self, packet, category, text, connection=None):
        event = Event(packet, category, text)
        self.events.append(event)
        if connection:
            connection.events.append(event)
        return event

    def for_handle(self, handle) -> Connection:
        """Active connection, creating one for traffic whose setup was not captured."""
        connection = self.active.get(handle)
        if connection is None:
            connection = self._new(handle)
        return connection

    def _new(self, handle, **kwargs):
        connection = Connection(len(self.connections), handle, **kwargs)
        self.connections.append(connection)
        self.active[handle] = connection
        return connection

    def _open(self, i, status, handle, peer, link, role="", address_type=""):
        cancelled, self._cancelling = self._cancelling, False
        if status == 0x02 and cancelled:  # the normal reply to a cancel, not a failure
            self.log(i, "Connection", "Connection attempt cancelled by the host")
            return None
        if status:
            self.failed.append(self.log(
                i, "Connection", f"Connection to {peer} failed: {error_name(status)}"))
            return None
        previous = self.active.pop(handle, None)
        connection = self._new(handle, link=link, peer=peer, role=role, start=i)
        device = self.device(peer)
        device.address_type = address_type or device.address_type
        earlier = len(device.connections)
        device.connections.append(connection.number)
        text = f"{link} connected to {peer}" + (f" (connection {earlier + 1})" if earlier else "")
        if previous:
            text += "; handle reused without a recorded disconnection"
        self.log(i, "Connection", text, connection)
        return connection

    def data(self, i, handle, received, length) -> Connection:
        connection = self.for_handle(handle)
        connection.packets.append(i)
        if received:
            connection.bytes_in += length
        else:
            connection.bytes_out += length
        return connection

    def command(self, i, body) -> Connection | None:
        if len(body) < 3:
            return None
        opcode, p = u16(body, 0), body[3:]
        if opcode in (0x200E, 0x0408):  # (LE) Create Connection Cancel
            self._cancelling = True
        if opcode == 0x0C13:
            self._local_name = p.split(b"\0")[0].decode("utf-8", "replace")
            if self.local:
                self.local.name = self._local_name
        offset = _COMMAND_HANDLES.get(opcode)
        if offset is None or len(p) < offset + 2:
            return None
        connection = self.active.get(u16(p, offset) & 0x0FFF)
        if connection:
            connection.packets.append(i)
            if opcode in (0x2019, 0x0413, 0x0411, 0x0406):
                category = {0x2019: "Encryption", 0x0413: "Encryption",
                            0x0411: "Authentication", 0x0406: "Disconnection"}[opcode]
                self.log(i, category, opcode_name(opcode), connection)
        return connection

    def event(self, i, body) -> Connection | None:
        if len(body) < 2:
            return None
        code, p = body[0], body[2:]
        try:
            return self._event(i, code, p)
        except IndexError:  # truncated event; the decoder reports it
            return None

    def _event(self, i, code, p):
        if code == 0x0E:
            self._command_complete(i, u16(p, 1), p[3:])
        elif code == 0x0F:
            if p[0] and u16(p, 2) in (0x0405, 0x200D, 0x2043):
                self.failed.append(self.log(
                    i, "Connection", f"{opcode_name(u16(p, 2))} rejected: {error_name(p[0])}"))
        elif code == 0x03 and len(p) >= 11:
            link = "SCO" if p[9] == 0 else "BR/EDR"
            return self._attach(i, self._open(i, p[0], u16(p, 1), address(p[3:9]), link))
        elif code == 0x2C and len(p) >= 9:
            return self._attach(i, self._open(i, p[0], u16(p, 1), address(p[3:9]), "SCO"))
        elif code == 0x2F:
            self._inquiry_result(i, p)
        elif code == 0x07 and len(p) >= 7 and not p[0]:
            self.device(address(p[1:7])).name = p[7:].split(b"\0")[0].decode("utf-8", "replace")
        elif code == 0x3E:
            return self._le_event(i, p[0], p[1:])
        offset = _EVENT_HANDLES.get(code)
        if offset is None or code == 0x03 or len(p) < offset + 2:
            return None
        connection = self.active.get(u16(p, offset) & 0x0FFF)
        if not connection:
            return None
        connection.packets.append(i)
        status = p[0]
        if code == 0x05 and not status:
            connection.end, connection.reason = i, f"{error_name(p[3])} (0x{p[3]:02X})"
            connection.reason_code = p[3]
            self.log(i, "Disconnection", f"Disconnected: {connection.reason}", connection)
            del self.active[connection.handle]
        elif code in (0x08, 0x30):
            if not status:
                connection.encrypted = True if code == 0x30 else bool(p[3])
            text = ("Encryption failed: " + error_name(status) if status
                    else "Encryption on" if connection.encrypted else "Encryption off")
            self.log(i, "Encryption", text, connection)
        elif code == 0x06:
            self.log(i, "Authentication", f"Authentication: {error_name(status)}", connection)
        elif code == 0x0C and not status:
            self._remote_version(i, connection, p)
        return connection

    def _remote_version(self, i, connection, p):
        values = (("LMP version", version_name(p[3]), p[3:4], p[3], "Version"),
                  ("company", company(u16(p, 4)), p[4:6], u16(p, 4), "Company Identifier"),
                  ("LMP subversion", f"0x{u16(p, 6):04X}", p[6:8], u16(p, 6), "Subversion"))
        for name, text, raw, number, decoded in values:
            if connection.peer:
                self.device(connection.peer).properties[name] = text
            self.add_fact(connection, Fact("Controller Version", name, text, raw.hex(" "),
                                           "Remote Version", "", i, number=number, target=decoded))

    def _attach(self, i, connection):
        if connection:
            connection.packets.append(i)
        return connection

    def _command_complete(self, i, opcode, r):
        if opcode in (0x200E, 0x0408) and r and r[0]:
            self._cancelling = False  # the cancel itself was refused
        if not r or r[0]:
            return
        if opcode == 0x1009 and len(r) >= 7:
            self.local = self.device(address(r[1:7]), local=True)
            self.local.local = True
            self.local.name = self._local_name or self.local.name
        elif opcode == 0x1001 and len(r) >= 9:
            values = (("HCI version", version_name(r[1]), r[1:2], r[1], "HCI Version"),
                      ("LMP version", version_name(r[4]), r[4:5], r[4], "LMP Version"),
                      ("company", company(u16(r, 5)), r[5:7], u16(r, 5), "Company Identifier"))
            self._version = {name: text for name, text, *_ in values}
            self._local_version = [
                Fact("Controller Version", name, text, raw.hex(" "), "Local Version", "", i,
                     number=number, target=decoded) for name, text, raw, number, decoded in values]
        if self.local and hasattr(self, "_version"):
            self.local.properties.update(self._version)
        if self.local and self._local_version:
            for fact in self._local_version:
                self.local.identity.add(fact)
            self._local_version = None

    def _le_event(self, i, sub, p):
        if sub in (0x01, 0x0A):
            timing = 11 if sub == 0x01 else 23
            role = "central" if p[3] == 0 else "peripheral"
            kind = {0: "public", 1: "random"}.get(p[4], "resolved identity")
            connection = self._open(i, p[0], u16(p, 1), address(p[5:11]), "LE", role, kind)
            if connection:
                connection.parameters.append((i, _timing(p, timing)))
                connection.timing.append((i, *_timing_values(p, timing)))
            return self._attach(i, connection)
        if sub in (0x02, 0x0D):
            (self._advertising if sub == 0x02 else self._extended_advertising)(i, p)
            return None
        offset = _LE_HANDLES.get(sub)
        if offset is None or len(p) < offset + 2:
            return None
        connection = self.active.get(u16(p, offset) & 0x0FFF)
        if connection:
            connection.packets.append(i)
            if sub == 0x03 and not p[0]:
                connection.parameters.append((i, _timing(p, 3)))
                connection.timing.append((i, *_timing_values(p, 3)))
                self.log(i, "Connection", "Parameters updated: " + _timing(p, 3), connection)
        return connection

    def _report(self, i, addr, address_type, data):
        """One advertising report: count it, and take the name and identity-like fields."""
        device = self.device(addr)
        device.advertising_reports += 1
        device.address_type = address_type
        for ad_type, value, _ in ad_structures(data):
            if ad_type in (0x08, 0x09):
                device.name = value.decode("utf-8", "replace")
        for name, text, raw, number, decoded in advertising_facts(data, COMPANIES):
            device.identity.add(Fact("Advertising", name, text, raw.hex(" "), "advertising", "",
                                     i, number=number, target=decoded))

    def _advertising(self, i, p):
        offset = 1
        for _ in range(p[0] if p else 0):
            if offset + 9 > len(p):
                return
            length = p[offset + 8]
            self._report(i, address(p[offset + 2:offset + 8]),
                         "public" if p[offset + 1] == 0 else "random",
                         p[offset + 9:offset + 9 + length])
            offset += 10 + length

    def _extended_advertising(self, i, p):
        """LE Extended Advertising Report: a 24 byte header, then the data."""
        offset = 1
        for _ in range(p[0] if p else 0):
            if offset + 24 > len(p):
                return
            length = p[offset + 23]
            self.extended_reports += 1
            if p[offset + 2] != 0xFF:  # 0xFF: anonymous, no address
                kind = {0: "public", 1: "random"}.get(p[offset + 2], "resolved identity")
                self._report(i, address(p[offset + 3:offset + 9]), kind,
                             p[offset + 24:offset + 24 + length])
            offset += 24 + length

    def _inquiry_result(self, i, p):
        """Extended Inquiry Result: the Device ID record of a BR/EDR device."""
        if len(p) < 15 or p[0] < 1:
            return
        device = self.device(address(p[1:7]))
        record = eir_device_id(p[15:])
        if record is None:
            return
        for name, text, raw, number, decoded in pnp_values(record, COMPANIES, wide=True):
            device.identity.add(Fact("EIR Device ID", name, text, raw.hex(" "), "EIR Device ID",
                                     "", i, number=number, target="Device ID"))

    def label(self, number) -> str:
        """Handle, plus the connection's ordinal when there is more than one."""
        text = f"0x{self.connections[number].handle:04X}"
        return f"{text} #{number + 1}" if len(self.connections) > 1 else text

    def title(self, number) -> str:
        peer = self.connections[number].peer
        return f"Connection Handle {self.label(number)}" + (f" => {peer}" if peer else "")

    def reconnections(self) -> Counter:
        return Counter({a: len(d.connections) - 1 for a, d in self.devices.items()
                        if len(d.connections) > 1})
