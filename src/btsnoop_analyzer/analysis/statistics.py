"""Distributions, summary tables and traffic rates. Bar View, Grid View and the
Statistics tree branch are all built from the same groups, so their totals agree."""
from collections import defaultdict
from dataclasses import dataclass

import numpy as np

from ..decoders import att, hci
from ..decoders.hci_names import event_name, opcode_name
from . import session

MAX_BINS = 200_000
SIZE_BINS = (8, 16, 32, 64, 128, 256, 512, 1024)


@dataclass
class Group:
    label: str
    packets: object  # sorted packet indices


@dataclass
class Table:
    headers: tuple
    rows: list  # (first packet or None, cell, ...)


@dataclass
class Rates:
    interval: float
    time: np.ndarray  # bin start, seconds from the first record
    packets_in: np.ndarray  # per second
    packets_out: np.ndarray
    bytes_in: np.ndarray
    bytes_out: np.ndarray


class Statistics:
    def __init__(self, capture):
        self.capture = capture
        reader = capture.reader
        stamps = np.asarray(reader.timestamps, dtype=np.int64)
        self.seconds = (stamps - stamps[0]) / 1e6 if len(stamps) else np.zeros(0)
        self.lengths = np.asarray(reader.lengths, dtype=np.int64)
        self.received = (np.asarray(reader.flags, dtype=np.int64) & 1).astype(bool)
        self._protocols = self._devices = None

    def warm(self):
        """Compute the costly groups ahead of time (called from the loader thread)."""
        self.protocols()
        self.device_traffic()
        return self

    # -- traffic rate ------------------------------------------------------
    def rates(self, interval: float) -> Rates:
        if not len(self.seconds):
            empty = np.zeros(0)
            return Rates(interval, empty, empty, empty, empty, empty)
        # Timestamps need not be monotonic in a damaged capture
        start, span = self.seconds.min(), self.seconds.max() - self.seconds.min()
        interval = max(interval, span / MAX_BINS)
        index = ((self.seconds - start) / interval).astype(np.int64)
        bins = int(index.max()) + 1

        def total(mask, weights=None):
            selected = None if weights is None else weights[mask]
            return np.bincount(index[mask], selected, bins) / interval

        inbound, outbound = self.received, ~self.received
        return Rates(interval, start + np.arange(bins) * interval, total(inbound),
                     total(outbound), total(inbound, self.lengths), total(outbound, self.lengths))

    def in_range(self, start: float, stop: float) -> np.ndarray:
        return np.flatnonzero((self.seconds >= start) & (self.seconds <= stop))

    # -- distributions -----------------------------------------------------
    def protocols(self):
        if self._protocols is None:
            capture, a = self.capture, self.capture.analysis
            types = np.asarray(capture.types, dtype=np.int64)
            kind = np.asarray(a.kind, dtype=np.int64)
            found = defaultdict(list)
            for ptype in np.unique(types[kind == session.NO_PDU]):
                found[f"HCI {hci.type_name(int(ptype))}"].append(
                    np.flatnonzero((kind == session.NO_PDU) & (types == ptype)))
            for value, name in ((session.ATT, "ATT"), (session.SMP, "SMP"),
                                (session.SIGNALING, "L2CAP"), (session.FRAGMENT, "L2CAP")):
                packets = np.flatnonzero(kind == value)
                if len(packets):
                    found[name].append(packets)
            for i in a.pdus.get(session.OTHER, ()):  # named by channel
                found[capture.protocol(i)].append([i])
            self._protocols = [Group(name, np.sort(np.concatenate(parts)))
                               for name, parts in found.items()]
        return self._protocols

    def hci_types(self):
        return [Group(hci.type_name(t), p) for t, p in sorted(self.capture.by_type.items())]

    def commands_and_events(self):
        by_type = self.capture.by_type
        return [Group(name, by_type[t]) for t, name in
                ((hci.COMMAND, "Commands"), (hci.EVENT, "Events")) if t in by_type]

    def _by_code(self, ptype, label):
        return [Group(label(code), packets)
                for (kind, code), packets in sorted(self.capture.by_code.items()) if kind == ptype]

    def hci_opcodes(self):
        return self._by_code(hci.COMMAND, lambda c: f"0x{c:04X} {opcode_name(c)}")

    def hci_events(self):
        def label(code):
            value = f"0x3E/{code & 0xFF:02X}" if code > 0xFF else f"0x{code:02X}"
            return f"{value} {event_name(code)}"
        return self._by_code(hci.EVENT, label)

    def att_opcodes(self):
        return [Group(f"0x{op:02X} {att.opcode_name(op)}", packets)
                for (kind, op), packets in sorted(self.capture.analysis.by_opcode.items())
                if kind == session.ATT]

    def connection_events(self):
        found = defaultdict(list)
        for event in self.capture.analysis.tracker.events:
            found[event.category].append(event.packet)
        return [Group(k, v) for k, v in found.items()]

    def gatt_handles(self):
        a = self.capture.analysis
        groups = []
        for (number, server), db in sorted(a.gatt.databases.items()):
            handle = a.tracker.connections[number].handle
            for attribute, packets in sorted(db.operations.items()):
                label = db.label(attribute)
                if not label and server == "peer":
                    label = a.voice.role(number, attribute)
                text = f"0x{handle:04X} {server} 0x{attribute:04X} {label}"
                groups.append(Group(text.strip(), packets))
        return groups

    def device_traffic(self):
        """ACL/SCO/ISO packets per remote device."""
        if self._devices is None:
            capture = self.capture
            types = np.asarray(capture.types, dtype=np.int64)
            data = np.isin(types, (hci.ACL, hci.SCO, hci.ISO))
            numbers = np.asarray(capture.analysis.connection, dtype=np.int64)
            found = defaultdict(list)
            for c in capture.analysis.tracker.connections:
                found[c.peer or f"unknown (handle 0x{c.handle:04X})"].append(c.number)
            groups = ((name, np.flatnonzero(data & np.isin(numbers, wanted)))
                      for name, wanted in found.items())
            self._devices = [Group(name, packets) for name, packets in groups if len(packets)]
        return self._devices

    def connections(self):
        return [Group(f"0x{c.handle:04X} {c.peer or 'unknown'}"
                      + (f" #{c.number + 1}" if c.start is not None else ""), c.packets)
                for c in self.capture.analysis.tracker.connections]

    def packet_sizes(self):
        which = np.searchsorted(SIZE_BINS, self.lengths, side="left")
        groups = []
        for n in range(len(SIZE_BINS) + 1):
            packets = np.flatnonzero(which == n)
            if len(packets):
                low = SIZE_BINS[n - 1] + 1 if n else 0
                label = f"{low}-{SIZE_BINS[n]}" if n < len(SIZE_BINS) else f"over {low - 1}"
                groups.append(Group(f"{label} bytes", packets))
        return groups

    def table(self, groups, label="Item", format_time=str) -> Table:
        """Count, share of the listed groups, bytes by direction, first and last seen."""
        total = sum(len(g.packets) for g in groups)
        rows = []
        for group in groups:
            if not len(group.packets):
                continue
            index = np.asarray(group.packets, dtype=np.int64)
            lengths, inbound = self.lengths[index], self.received[index]
            first, last = int(index[0]), int(index[-1])
            rows.append((first, group.label, len(index), round(100 * len(index) / total, 3),
                         int(lengths[inbound].sum()), int(lengths[~inbound].sum()),
                         format_time(first), format_time(last)))
        return Table((label, "Count", "Percent", "Bytes in", "Bytes out", "First seen",
                      "Last seen"), rows)


# name -> (Statistics method, label column)
DISTRIBUTIONS = {
    "HCI packet types": ("hci_types", "HCI type"),
    "Commands versus events": ("commands_and_events", "Kind"),
    "ATT operations": ("att_opcodes", "ATT opcode"),
    "Connection events": ("connection_events", "Category"),
    "Protocols": ("protocols", "Protocol"),
    "Device traffic": ("device_traffic", "Device"),
}
GRIDS = {
    "HCI opcode frequency": ("hci_opcodes", "Command"),
    "HCI event frequency": ("hci_events", "Event"),
    "ATT opcode frequency": ("att_opcodes", "ATT opcode"),
    "GATT handle frequency": ("gatt_handles", "Attribute"),
    "Device statistics": ("device_traffic", "Device"),
    "Connection statistics": ("connections", "Connection"),
    "Packet size distribution": ("packet_sizes", "Size"),
    "Protocol distribution": ("protocols", "Protocol"),
    "HCI packet types": ("hci_types", "HCI type"),
}
