"""Packet index over a BTSnoop file: compact per-packet columns, decoding on demand."""
from array import array
from collections import Counter, defaultdict
from functools import lru_cache

from ..analysis import session
from ..analysis.identity import product_version
from ..decoders import att, hci, l2cap, smp
from ..decoders.field import Decoded, Field, flatten
from ..profiles import atvv_frames
from .timestamps import Timeline, is_valid
from .reader import DATALINK_H4, PROGRESS_STEP, BtsnoopReader, Cancelled


class Capture:
    def __init__(self, path, progress=None, cancelled=None):
        """progress(done_percent) is called while loading; cancelled() aborts the load."""
        def scan_progress(done, total):
            if progress:
                progress(done * 50 // total)

        self.reader = BtsnoopReader(path, scan_progress, cancelled)
        self.types = array("B")
        self.handles = array("i")  # -1 when the packet has no connection handle
        self.codes = array("i")  # command opcode or event key, else -1
        self.type_counts = Counter()
        self.by_type = defaultdict(lambda: array("L"))
        self.by_code = defaultdict(lambda: array("L"))  # (type, code) -> packets
        self.by_handle = defaultdict(lambda: array("L"))  # ACL/SCO/ISO handle -> packets
        try:
            self.timeline = Timeline()
            self.analysis = session.Analysis(self)
            self._build(progress, cancelled)
            self.analysis.finalize()
        except BaseException:
            self.close()
            raise
        self.voice_reports = {}  # AUDIO_START packet -> atvv_frames.FrameReport
        self.decode = lru_cache(maxsize=2048)(self._decode)

    def _build(self, progress, cancelled):
        total = len(self.reader)
        for i in range(total):
            ptype, body = self._split(i, self.reader.data(i))
            code, handle = hci.classify(ptype, body)
            self.types.append(ptype)
            self.codes.append(code)
            self.handles.append(handle)
            self.type_counts[ptype] += 1
            self.by_type[ptype].append(i)
            if code >= 0:
                self.by_code[ptype, code].append(i)
            if handle >= 0:
                self.by_handle[handle].append(i)
            self.timeline.add(self.reader.timestamps[i])
            self.analysis.feed(i, ptype, body, self.received(i))
            if i % PROGRESS_STEP == 0:
                if cancelled and cancelled():
                    raise Cancelled
                if progress:
                    progress(50 + i * 50 // total)

    def _split(self, i, data):
        """Return (HCI packet type, bytes after any H4 indicator)."""
        if self.reader.datalink == DATALINK_H4:
            return (data[0], data[1:]) if data else (0, b"")
        flags = self.reader.flags[i]  # H1: the type is implied by the record flags
        if flags & 2:
            return (hci.EVENT if flags & 1 else hci.COMMAND), data
        return hci.ACL, data

    def __len__(self):
        return len(self.reader)

    def data(self, i):
        return self.reader.data(i)

    def body(self, i):
        return self._split(i, self.data(i))[1]

    def received(self, i) -> bool:
        """True for controller to host (record flag bit 0)."""
        return bool(self.reader.flags[i] & 1)

    def relative(self, i) -> float:
        return self.timeline.elapsed[i] / 1e6

    def delta(self, i) -> float:
        elapsed = self.timeline.elapsed
        return (elapsed[i] - elapsed[i - 1]) / 1e6 if i else 0.0

    @property
    def duration(self) -> float:
        return self.relative(len(self) - 1) if len(self) else 0.0

    def valid_range(self) -> tuple[int, int] | None:
        """First and last packet with a usable wall-clock time."""
        stamps = self.reader.timestamps
        first = next((i for i in range(len(self)) if is_valid(stamps[i])), None)
        if first is None:
            return None
        return first, next(i for i in range(len(self) - 1, -1, -1) if is_valid(stamps[i]))

    def protocol(self, i) -> str:
        names = {session.ATT: "ATT", session.SMP: "SMP", session.SIGNALING: "L2CAP",
                 session.OTHER: "L2CAP", session.FRAGMENT: "L2CAP"}
        kind = self.analysis.kind[i]
        if kind == session.OTHER:
            key = (self.analysis.connection[i], self.analysis.cid[i])
            return self.analysis.channels.get(key, "L2CAP")
        return names.get(kind, f"HCI {hci.type_name(self.types[i])}")

    def endpoints(self, i) -> tuple[str, str]:
        """(source, destination). Data packets use device addresses when known."""
        ends = ("Host", "Controller")
        number = self.analysis.connection[i]
        if self.types[i] in (hci.ACL, hci.SCO, hci.ISO) and number >= 0:
            tracker = self.analysis.tracker
            local = tracker.local.address if tracker.local else "Local"
            ends = (local, tracker.connections[number].peer or "Peer")
        return ends[::-1] if self.received(i) else ends

    def info(self, i) -> str:
        a, kind = self.analysis, self.analysis.kind[i]
        if kind == session.NO_PDU:
            return hci.summary(self.types[i], self.body(i))
        if kind == session.FRAGMENT:
            last = a.fragment_of.get(i)
            return ("L2CAP fragment" if last is None
                    else f"L2CAP fragment, reassembled in packet {last + 1}")
        opcode = a.opcode[i]
        if kind == session.ATT and opcode >= 0:
            text = att.opcode_name(opcode)
            if a.attribute[i] >= 0:
                text += f", handle 0x{a.attribute[i]:04X}"
                if label := a.attribute_label(i):
                    text += f" [{label}]"
            if value := att.value_of(a.payload(i)):
                text += f", {len(value)} bytes"
            text += self._pnp_text(i)
            voice = a.voice.voices.get(a.connection[i])
            if voice and i in voice.messages:
                note = "" if a.voice_confirmed(a.connection[i]) else " (inferred)"
                text += f": {voice.messages[i]}{note}"
            if found := atvv_frames.lookup(self, i):
                text += f": {atvv_frames.describe(*found)}"
            return text
        if kind == session.SMP and opcode >= 0:
            return smp.code_name(opcode)
        if kind == session.SIGNALING and opcode >= 0:
            return l2cap.signal_name(opcode)
        return f"L2CAP data, CID 0x{a.cid[i]:04X}, {len(a.payload(i))} bytes"

    def _pnp_text(self, i) -> str:
        """", PnP ID: vendor 0x057A, ..." for a packet that carries a PnP ID, else "".

        att.value_of knows only some PDUs, so the facts decide: they were found in this packet.
        """
        found = {f.name: f for f in self.analysis.identity_facts.get(i, ()) if f.group == "PnP ID"}
        if len(found) < 4:
            return ""
        title = "PnP ID (inferred)" if found["vendor ID"].basis == "inferred" else "PnP ID"
        return (f", {title}: vendor 0x{found['vendor ID'].number:04X}, "
                f"product 0x{found['product ID'].number:04X}, "
                f"version {product_version(found['product version'].number, raw=False)}")

    def _identity_fields(self, i, base, reassembled):
        """Decoded fields for the identity values this packet carries, as children of ATT."""
        fields, groups = [], {}
        for fact in self.analysis.identity_facts.get(i, ()):
            offset = base + fact.offset
            child = Field(fact.target, fact.value, offset, fact.length, fact.source,
                          reassembled=reassembled)
            if fact.group == "PnP ID":
                title = "PnP ID (inferred)" if fact.basis == "inferred" else "PnP ID"
            elif fact.target == "System ID":
                title = "System ID"
            else:
                fields.append(child)
                continue
            group = groups.get(title)
            if group is None:
                group = groups[title] = Field(title, "", offset, 0, reassembled=reassembled)
                fields.append(group)
            group.children.append(child)
            group.length = max(group.length, offset + fact.length - group.offset)
            group.value = f"{group.length} bytes"
        return fields

    def _decode(self, i):
        a = self.analysis
        return self.decode_bytes(i, self.data(i), a.pdu(i) if i in a.fragments else b"")

    def decode_bytes(self, i, data, reassembled):
        """Decode packet i from the given bytes (the originals or a masked copy)."""
        indicator = self.reader.datalink == DATALINK_H4
        decoded = hci.decode(self.types[i], data, indicator)
        a = self.analysis
        errors = decoded.errors + a.errors.get(i, [])
        if a.kind[i] in (session.NO_PDU, session.FRAGMENT):
            return Decoded(decoded.fields, errors)
        hint = self.protocol(i)
        acl = decoded.fields[-1]
        if reassembled:
            layers, more = l2cap.decode(reassembled, 0, hint)
            for f in flatten(layers):
                f.reassembled = True
            packets = ", ".join(str(n + 1) for n in a.fragments[i])
            layers[0].children.append(Field("Reassembled From", f"packets {packets}", 0,
                                            len(reassembled), reassembled=True))
        else:
            if acl.children[-1].name == "L2CAP Payload":
                acl.children.pop()
            layers, more = l2cap.decode(data, 5 if indicator else 4, hint)
        if found := atvv_frames.lookup(self, i):
            frame, piece = found[1], found[2]
            if piece == 1 and frame.seq is not None:
                # offsets of the ATT value: L2CAP header, then opcode and handle
                offset = 7 if reassembled else (5 if indicator else 4) + 7
                group = atvv_frames.header_field(reassembled or data, offset, bool(reassembled))
                if group:
                    layers[-1].children.append(group)
            if text := frame.problem_text:
                errors.append(f"ATVV frame (inferred): {text}")
        if i in a.identity_facts:
            start = 4 if reassembled else (5 if indicator else 4) + 4  # the ATT opcode
            layers[-1].children.extend(self._identity_fields(i, start, bool(reassembled)))
        return Decoded(decoded.fields + layers, errors + more, reassembled)

    def close(self):
        self.reader.close()
