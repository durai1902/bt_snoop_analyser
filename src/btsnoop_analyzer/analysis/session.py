"""Single-pass protocol analysis: reassembly, connections, ATT/GATT and SMP."""
from array import array
from collections import defaultdict

from ..decoders import att, hci, l2cap
from ..profiles.atvv import AtvvDetector
from ..decoders.hci_names import COMPANIES
from .connections import ConnectionTracker, u16
from .gatt import GattAnalyzer
from .identity import read_facts

NO_PDU, ATT, SMP, SIGNALING, OTHER, FRAGMENT = range(6)


class Analysis:
    def __init__(self, capture):
        self.capture = capture
        self.tracker = ConnectionTracker()
        self.gatt = GattAnalyzer()
        self.voice = AtvvDetector()
        # per-packet columns
        self.connection = array("i")  # Connection.number or -1
        self.kind = array("B")  # what the packet completes: ATT, SMP, ...
        self.cid = array("i")
        self.opcode = array("h")  # ATT opcode, SMP code or signaling code
        self.attribute = array("i")  # attribute handle
        self.local_server = array("B")
        self.fragments: dict[int, tuple] = {}  # completing packet -> all source packets
        self.fragment_of: dict[int, int] = {}  # earlier fragment -> completing packet
        self.errors: dict[int, list] = defaultdict(list)
        self.pdus = defaultdict(lambda: array("L"))  # kind -> packets
        self.by_opcode = defaultdict(lambda: array("L"))  # (kind, opcode) -> packets
        self.malformed = []  # (packet, message) HCI header problems
        self.smp_events = []  # (packet, connection number, text)
        self.identity_facts: dict[int, list] = defaultdict(list)  # packet -> facts decoded there
        self.channels: dict[tuple, str] = {}  # (connection, cid) -> protocol name
        self._pending: dict[tuple, tuple] = {}  # (handle, received) -> (packets, bytearray)

    def feed(self, i, ptype, body, received):
        for column, value in ((self.connection, -1), (self.kind, NO_PDU), (self.cid, -1),
                              (self.opcode, -1), (self.attribute, -1), (self.local_server, 0)):
            column.append(value)
        connection = None
        if error := hci.length_error(ptype, body):
            self.malformed.append((i, error))
        if ptype == hci.COMMAND:
            connection = self.tracker.command(i, body)
        elif ptype == hci.EVENT:
            connection = self.tracker.event(i, body)
            if connection and connection.end == i:
                self._disconnected(connection)
        elif ptype in (hci.ACL, hci.SCO, hci.ISO) and len(body) >= 2:
            handle = u16(body, 0) & 0x0FFF
            connection = self.tracker.data(i, handle, received, len(body))
            if ptype == hci.ACL and len(body) >= 4:
                self.connection[i] = connection.number
                self._reassemble(i, connection, body, received)
        if connection:
            self.connection[i] = connection.number

    def _disconnected(self, connection):
        for received in (False, True):
            pending = self._pending.pop((connection.handle, received), None)
            if pending:
                self.errors[pending[0][-1]].append("L2CAP PDU incomplete at disconnection")
        self.gatt.disconnected(connection.number)

    def _reassemble(self, i, connection, body, received):
        key = (connection.handle, received)
        data = body[4:]
        if (body[1] >> 4) & 3 != 1:  # first fragment
            previous = self._pending.pop(key, None)
            if previous:
                self.errors[previous[0][-1]].append("L2CAP PDU never completed")
            packets, buffer = [i], bytearray(data)
        else:
            pending = self._pending.pop(key, None)
            if pending is None:
                self.errors[i].append("L2CAP continuation without a start fragment")
                return
            packets, buffer = pending
            packets.append(i)
            buffer += data
        if len(buffer) < 4 or len(buffer) - 4 < u16(buffer, 0):
            self._pending[key] = (packets, buffer)
            self.kind[i] = FRAGMENT
            return
        if len(packets) > 1:
            self.fragments[i] = tuple(packets)
            for earlier in packets[:-1]:
                self.fragment_of[earlier] = i
        self._pdu(i, connection, received, u16(buffer, 2), bytes(buffer[4:4 + u16(buffer, 0)]))

    def _pdu(self, i, connection, received, cid, payload):
        self.cid[i] = cid
        if cid == l2cap.CID_ATT:
            kind = ATT
        elif cid in (l2cap.CID_SMP, l2cap.CID_SMP_BREDR):
            kind = SMP
        elif cid in l2cap.SIGNALING_CIDS:
            kind = SIGNALING
        else:
            kind = OTHER
        self.kind[i] = kind
        self.pdus[kind].append(i)
        if kind == OTHER or not payload:
            return
        opcode = payload[0]
        self.opcode[i] = opcode
        self.by_opcode[kind, opcode].append(i)
        if kind == ATT:
            self._att(i, connection, received, payload)
        elif kind == SMP:
            self._smp(i, connection, received, payload)
        else:
            self._signal(connection, payload)

    def _att(self, i, connection, received, pdu):
        timestamp = self.capture.timeline.elapsed[i]
        server, handle = self.gatt.feed(i, connection, received, timestamp, pdu)
        self.attribute[i] = handle
        self.local_server[i] = server == "local"
        opcode = pdu[0]
        if server == "peer" and handle >= 0:
            if opcode in (0x12, 0x52):
                self.voice.write(i, connection.number, handle, att.value_of(pdu))
            elif opcode == 0x1B:
                self.voice.notification(i, connection.number, handle, att.value_of(pdu), timestamp)
        if opcode == 0x01 and len(pdu) >= 5:
            self.tracker.log(i, "GATT Events", f"ATT error {att.error_name(pdu[4])} for "
                             f"{att.opcode_name(pdu[1])}, handle 0x{handle:04X}", connection)
        elif opcode == 0x03:
            self.tracker.log(i, "GATT Events", f"MTU exchange, effective {connection.mtu}",
                             connection)
        elif opcode == 0x1D:
            self.tracker.log(i, "GATT Events", f"Indication, handle 0x{handle:04X}", connection)

    def _smp(self, i, connection, received, pdu):
        from ..decoders.smp import REASONS, code_name
        text = f"{'Peer' if received else 'Local'}: {code_name(pdu[0])}"
        if pdu[0] == 5 and len(pdu) > 1:
            text += f" ({REASONS.get(pdu[1], 'Reserved')})"
        self.smp_events.append((i, connection.number, text))
        self.tracker.log(i, "Pairing", text, connection)

    def _signal(self, connection, pdu):
        """Remember which protocol each dynamic channel carries."""
        number, code = connection.number, pdu[0]
        if len(pdu) >= 8 and code in (0x02, 0x14):
            psm, source = u16(pdu, 4), u16(pdu, 6)
            name = l2cap.PSMS.get(psm, f"PSM 0x{psm:04X}")
            self.channels[number, source] = name
            self.channels[number, "request", pdu[1]] = name
        elif len(pdu) >= 12 and code == 0x17:  # Enhanced Credit Based: up to five source CIDs
            psm = u16(pdu, 4)
            name = l2cap.PSMS.get(psm, f"PSM 0x{psm:04X}")
            for offset in range(12, len(pdu) - 1, 2):
                if source := u16(pdu, offset):
                    self.channels[number, source] = name
            self.channels[number, "request", pdu[1]] = name
        elif len(pdu) >= 14 and code == 0x15:  # LE Credit Based response
            name = self.channels.pop((number, "request", pdu[1]), None)
            if name and u16(pdu, 12) == 0 and (destination := u16(pdu, 4)):
                self.channels[number, destination] = name
        elif len(pdu) >= 12 and code == 0x18:  # Enhanced Credit Based response
            name = self.channels.pop((number, "request", pdu[1]), None)
            if name and u16(pdu, 10) in (0, 0x0004):  # 0x0004: some channels refused (CID 0)
                for offset in range(12, len(pdu) - 1, 2):
                    if destination := u16(pdu, offset):
                        self.channels[number, destination] = name
        elif len(pdu) >= 8 and code == 0x03:
            destination, source = u16(pdu, 4), u16(pdu, 6)
            name = self.channels.get((number, source))
            if name:
                self.channels[number, destination] = name

    def finalize(self):
        """Run once after the last packet."""
        repaired = {n for i, n, _ in self.smp_events if self.opcode[i] == 0x01}
        self.gatt.carry_over(self.tracker.connections, repaired)
        self._identify()

    def _identify(self):
        """Turn the recorded attribute values into identity facts of each peer device.

        Done once at the end because the basis (confirmed, carried over, inferred) depends
        on discovery that may come later and on the names carried between connections.
        """
        tracker = self.tracker
        tracker.flush_facts()
        for read in sorted(self.gatt.reads, key=lambda r: r.packet):
            db = self.gatt.databases.get((read.connection, "peer"))
            for fact in read_facts(read, db, COMPANIES):
                tracker.add_fact(tracker.connections[read.connection], fact)
                if fact.offset is not None:
                    self.identity_facts[fact.packet].append(fact)
        tracker.flush_facts()

    # -- queries -----------------------------------------------------------
    def pdu(self, i) -> bytes:
        """The whole L2CAP PDU (header included) completed by packet i."""
        sources = self.fragments.get(i, (i,))
        return b"".join(self.capture.body(n)[4:] for n in sources)

    def payload(self, i) -> bytes:
        pdu = self.pdu(i)
        return pdu[4:4 + u16(pdu, 0)]

    def voice_confirmed(self, number) -> bool:
        """True when discovery shows the ATV Voice UUIDs on the detected handles."""
        voice, db = self.voice.voices.get(number), self.gatt.databases.get((number, "peer"))
        if voice is None or db is None:
            return False
        expected = ((voice.tx, "AB5E0002"), (voice.control, "AB5E0004"), (voice.audio, "AB5E0003"))
        return all(handle is None or db.resolve(handle)[0].startswith(prefix)
                   for handle, prefix in expected)

    def voice_basis(self, number) -> str:
        return "confirmed by discovery" if self.voice_confirmed(number) else "inferred"

    def database(self, i):
        key = (self.connection[i], "local" if self.local_server[i] else "peer")
        return self.gatt.databases.get(key)

    def attribute_label(self, i) -> str:
        """Resolved UUID name, or an explicitly inferred role."""
        handle, db = self.attribute[i], self.database(i)
        if handle < 0 or db is None:
            return ""
        label = db.label(handle)
        if not label and not self.local_server[i]:
            label = self.voice.role(self.connection[i], handle)
        return label
