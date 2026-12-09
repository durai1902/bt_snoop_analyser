"""Tree branches built from protocol analysis. Absent categories are not shown."""
from array import array

import numpy as np

from ..analysis import identity as identity_module
from ..analysis import pairing, session
from ..analysis.identity import CARRIED, INFERRED, product_version
from ..core.timestamps import format_timestamp
from ..decoders import att, l2cap, smp
from ..decoders.uuids import describe
from ..profiles import atvv, atvv_frames
from . import issue_nodes
from . import packet_table as pt
from .content import AudioSessions, FactDetail, Frames, Listing, Packets, Rows, pairs


def build(view, root):
    _devices(view, root)
    _connections(view, root)
    _protocols(view, root)
    _gatt(view, root)
    _events(view, root)


def merge(*lists):
    """Sorted union of already-sorted packet lists, without a Python-level loop."""
    arrays = [np.asarray(x, dtype=np.int64) for x in lists if len(x)]
    if not arrays:
        return array("L")
    joined = np.sort(np.concatenate(arrays))
    return array("L", joined.astype(f"u{array('L').itemsize}").tobytes())


def _when(view, packet):
    return format_timestamp(view.capture.reader.timestamps[packet], view.options.local_time)


def _event_rows(view, events):
    return Rows(("Packet", "Timestamp", "Category", "Event"), [
        (e.packet, e.packet + 1, _when(view, e.packet), e.category, e.text) for e in events])


def _device_summary(device):
    found = device.identity.summary()
    if found is None:
        return ("-", "-", "-", "-")
    vendor, product, version, basis = found
    return (f"0x{vendor:04X}", f"0x{product:04X}", product_version(version, raw=False), basis)


def _fact_rows(identity, facts):
    """Right-panel rows of one group: every value, the older ones marked."""
    names = list(dict.fromkeys(f.name for f in facts))
    rows = []
    for name in names:
        history = [f for f in facts if f.name == name]
        for n, f in enumerate(history):
            later = n < len(history) - 1 and (f.group, f.name) not in identity_module.MULTI
            rows.append((f.packet, f.name, f.value + (" (earlier)" if later else ""), f.raw,
                         f.source, f.basis or "-", f.packet + 1))
    return Rows(("Field", "Value", "Raw", "Source", "Basis", "Packet"), rows)


def _identity(view, parent, device):
    identity = device.identity
    for group, latest in identity.groups():
        facts = [f for f in identity.facts if f.group == group]
        first = latest[0]
        pnp = group == "PnP ID"
        label = f"{group}   [{first.tag}]" if pnp else group
        node = view._node(parent, label, _fact_rows(identity, facts),
                          muted=pnp and first.basis in (INFERRED, CARRIED),
                          tooltip=first.note() if pnp else "")
        for fact in latest:
            changes = identity.changed(fact)
            text = f"{fact.name}: {fact.value}" + (
                f" (changed, {changes} values)" if changes > 1 else "") + f"    [{fact.tag}]"
            view._node(node, text, FactDetail(fact, changes), folder=False,
                       muted=fact.basis in (INFERRED, CARRIED), tooltip=fact.note())


def _devices(view, root):
    tracker = view.capture.analysis.tracker
    if not tracker.devices:
        return
    parent = view._node(root, f"Devices ({len(tracker.devices)})", Rows(
        ("Address", "Side", "Type", "Name", "Connections", "Adv reports", "Vendor ID",
         "Product ID", "Version", "PnP Source"),
        [(None, d.address, "local" if d.local else "remote", d.address_type, d.name,
          len(d.connections), d.advertising_reports, *_device_summary(d))
         for d in tracker.devices.values()]))
    for device in tracker.devices.values():
        title = f"{device.address}" + (f" => {device.name}" if device.name else "")
        rows = [("address", device.address), ("side", "local" if device.local else "remote"),
                ("address type", device.address_type or "-"), ("name", device.name or "-"),
                ("connections", len(device.connections))]
        if device.advertising_reports:
            rows.append(("advertising reports", device.advertising_reports))
        node = view._node(parent, title, Listing(pairs(rows)))
        view._leaves(node, rows[1:])
        _identity(view, node, device)
        packets = merge(*(tracker.connections[n].packets for n in device.connections))
        if packets:
            view._node(node, f"Related Packets ({len(packets)})",
                       Packets(packets, pt.PACKET_COLUMNS), folder=False)


def _connection_information(view, connection):
    capture = view.capture
    start, end = connection.start, connection.end
    first = start if start is not None else (connection.packets[0] if connection.packets else 0)
    last = end if end is not None else len(capture) - 1
    seconds = capture.relative(last) - capture.relative(first)
    return [
        ("handle", f"0x{connection.handle:04X} ({connection.handle})"),
        ("link", connection.link),
        ("peer address", connection.peer or "unknown"),
        ("local role", connection.role or "unknown"),
        ("established", f"packet {start + 1}, {_when(view, start)}" if start is not None
         else "before the capture began"),
        ("disconnected", f"packet {end + 1}, {_when(view, end)}" if end is not None
         else "not seen (open at end of capture)"),
        ("reason", connection.reason or "-"),
        ("duration (secs)", f"{seconds:.3f}" + ("" if start is not None and end is not None
                                                else " (observed part only)")),
        ("encryption", {None: "no change seen", True: "on", False: "off"}[connection.encrypted]),
        ("ATT MTU", connection.mtu or "23 (no exchange seen)"),
    ]


def _connections(view, root):
    capture = view.capture
    tracker = capture.analysis.tracker
    if not tracker.connections and not tracker.failed:
        return
    parent = view._node(root, f"Connections ({len(tracker.connections)})", Rows(
        ("Handle", "Link", "Peer", "Start packet", "End packet", "Reason", "Packets"),
        [(c.start, tracker.label(c.number), c.link, c.peer,
          None if c.start is None else c.start + 1, None if c.end is None else c.end + 1,
          c.reason, len(c.packets)) for c in tracker.connections]))
    reconnections = tracker.reconnections()
    for connection in tracker.connections:
        node = view._node(parent, tracker.title(connection.number), Listing(pairs(
            _connection_information(view, connection))))
        view._node(node, "Connection Information", Listing(pairs(
            _connection_information(view, connection))), folder=False)
        view._node(node, f"Connection Events ({len(connection.events)})",
                   _event_rows(view, connection.events), folder=False)
        statistics = [("packets", len(connection.packets)),
                      ("data bytes received", connection.bytes_in),
                      ("data bytes sent", connection.bytes_out),
                      ("reconnections to this peer", reconnections[connection.peer])]
        view._node(node, "Connection Statistics", Listing(pairs(statistics)), folder=False)
        if connection.parameters:
            view._node(node, "Connection Parameters", Rows(
                ("Packet", "Parameters"),
                [(i, i + 1, text) for i, text in connection.parameters]), folder=False)
        view._node(node, f"Related Packets ({len(connection.packets)})",
                   Packets(connection.packets, pt.PACKET_COLUMNS), folder=False)
        found = [i for i in view.issues if i.connection == connection.number]
        if found:
            view._node(node, f"Troubleshooting ({len(found)})", issue_nodes.rows(view, found),
                       folder=False)
    if tracker.failed:
        view._node(parent, f"Failed Attempts ({len(tracker.failed)})",
                   _event_rows(view, tracker.failed), folder=False)


def _protocols(view, root):
    a = view.capture.analysis
    if not a.pdus:
        return
    parent = view._node(root, "Protocols")
    everything = merge(*a.pdus.values())
    layer = view._node(parent, f"L2CAP ({len(everything)})",
                       Packets(everything, pt.PACKET_COLUMNS))
    groups = ((session.SIGNALING, "Signaling", l2cap.signal_name),
              (session.OTHER, "Other Channels", None))
    for kind, title, name in groups:
        if kind not in a.pdus:
            continue
        node = view._node(layer, f"{title} ({len(a.pdus[kind])})",
                          Packets(a.pdus[kind], pt.PACKET_COLUMNS), folder=name is not None)
        if name:
            _by_opcode(view, node, kind, name, pt.PACKET_COLUMNS)
    if a.fragments:
        view._node(layer, f"Reassembled PDUs ({len(a.fragments)})",
                   Packets(sorted(a.fragments), pt.PACKET_COLUMNS), folder=False)
    for kind, title, name, columns in (
            (session.ATT, "ATT", att.opcode_name, pt.ATT_COLUMNS),
            (session.SMP, "SMP", smp.code_name, pt.PACKET_COLUMNS)):
        if kind in a.pdus:
            node = view._node(parent, f"{title} ({len(a.pdus[kind])})",
                              Packets(a.pdus[kind], columns))
            _by_opcode(view, node, kind, name, columns)
            if kind == session.SMP:
                _pairing(view, node)


def _pairing(view, parent):
    a = view.capture.analysis
    for number in sorted({n for _, n, _ in a.smp_events}):
        node = view._node(parent, f"Pairing, handle {a.tracker.label(number)}",
                          Listing(pairs(pairing.summary(a, number))))
        view._node(node, "Security Parameters", Listing(pairs(pairing.summary(a, number))),
                   folder=False)
        view._node(node, "Sequence", Rows(("Packet", "Timestamp", "Message"), [
            (i, i + 1, _when(view, i), text) for i, n, text in a.smp_events if n == number]),
            folder=False)


def _by_opcode(view, parent, kind, name, columns):
    for (k, opcode), packets in sorted(view.capture.analysis.by_opcode.items()):
        if k == kind:
            view._node(parent, f"opcode: 0x{opcode:02X} => {name(opcode)} ({len(packets)})",
                       Packets(packets, columns), folder=False)


def _server_name(view, number, server):
    return f"{view.capture.analysis.tracker.label(number)} {server} server"


def _attribute_rows(view, kind):
    rows = []
    for (number, server), db in sorted(view.capture.analysis.gatt.databases.items()):
        for a in db.of_kind(kind):
            extra = (f"0x{a.end:04X}" if a.end is not None
                     else att.properties_text(a.properties) if a.properties is not None else "")
            rows.append((None, _server_name(view, number, server), f"0x{a.handle:04X}",
                         describe(a.uuid), extra,
                         "" if a.value_handle is None else f"0x{a.value_handle:04X}"))
    return rows


def _gatt(view, root):
    a = view.capture.analysis
    if session.ATT not in a.pdus:
        return
    parent = view._node(root, "GATT Analysis")
    discovered = False
    for kind, title, headers in (
            ("service", "Services", ("Server", "Handle", "UUID", "End handle", "")),
            ("characteristic", "Characteristics",
             ("Server", "Declaration", "UUID", "Properties", "Value handle")),
            ("descriptor", "Descriptors", ("Server", "Handle", "UUID", "", ""))):
        rows = _attribute_rows(view, kind)
        if rows:
            discovered = True
            view._node(parent, f"{title} ({len(rows)})", Rows(headers, rows), folder=False)
    if not discovered:
        view._node(parent, "Services: not discovered in this capture", Listing([
            "No GATT discovery procedure was captured, so attribute handles cannot be mapped",
            "to UUIDs. Capture from before the first pairing to include discovery."]),
            folder=False)

    for title, opcodes in (("Read Operations", (0x08, 0x0A, 0x0C, 0x0E, 0x10, 0x20)),
                           ("Write Operations", (0x12, 0x16, 0x18, 0x52, 0xD2)),
                           ("Notifications", (0x1B, 0x23)), ("Indications", (0x1D,))):
        packets = merge(*(a.by_opcode.get((session.ATT, o), ()) for o in opcodes))
        if packets:
            view._node(parent, f"{title} ({len(packets)})", Packets(packets, pt.ATT_COLUMNS),
                       folder=False)
    _transactions(view, parent)
    _handles(view, parent)
    _voice(view, parent)


def _transaction_rows(view, transactions):
    return Rows(("Request", "Timestamp", "Server", "Operation", "Attribute", "Response",
                 "Delay (ms)", "Result"), [
        (t.request, t.request + 1, _when(view, t.request),
         _server_name(view, t.connection, t.server), att.opcode_name(t.opcode),
         f"0x{t.handle:04X}" if t.handle >= 0 else "",
         None if t.response is None else t.response + 1,
         None if t.delay is None else round(t.delay * 1000, 3),
         t.error or ("no response" if t.response is None else "ok")) for t in transactions])


def _transactions(view, parent):
    gatt = view.capture.analysis.gatt
    if gatt.transactions:
        view._node(parent, f"Transactions ({len(gatt.transactions)})",
                   _transaction_rows(view, gatt.transactions), folder=False)
    if gatt.orphans:
        view._node(parent, f"Unmatched Responses ({len(gatt.orphans)})",
                   Packets(gatt.orphans, pt.ATT_COLUMNS), folder=False)


def _handles(view, parent):
    a = view.capture.analysis
    node = view._node(parent, "Attribute Handles")
    for (number, server), db in sorted(a.gatt.databases.items()):
        if not db.operations:
            continue
        owner = view._node(node, _server_name(view, number, server))
        for handle, packets in sorted(db.operations.items()):
            label = db.label(handle)
            if not label and server == "peer":
                label = a.voice.role(number, handle)
            suffix = f" => {label}" if label else ""
            view._node(owner, f"handle: 0x{handle:04X} ({handle}){suffix} ({len(packets)})",
                       Packets(array("L", packets), pt.ATT_COLUMNS), folder=False)


def _voice(view, parent):
    for number, voice in sorted(view.capture.analysis.voice.voices.items()):
        a = view.capture.analysis
        confirmed = a.voice_confirmed(number)
        rows = [("basis", "confirmed by discovery of the ATV Voice UUIDs" if confirmed
                 else "inferred from message patterns, not from discovered UUIDs"),
                ("TX handle", f"0x{voice.tx:04X}"), ("control handle", f"0x{voice.control:04X}"),
                ("audio handle", "-" if voice.audio is None else f"0x{voice.audio:04X}"),
                ("declared frame size", voice.frame_size), ("ATVV version", voice.version_text),
                ("sessions", len(voice.sessions))]
        node = view._node(parent, f"Voice (ATVV, {a.voice_basis(number)}) "
                          f"({len(voice.sessions)} sessions)",
                          Listing(pairs(rows)))
        view._leaves(node, rows)
        _capabilities(view, node, voice)
        audio = view._node(node, "Audio Sessions", AudioSessions(number))
        for n, session_ in enumerate(voice.sessions):
            report = atvv_frames.assemble(view.capture, voice, session_)
            if report.frames:
                one = view._node(audio, f"Session {n + 1} (packet {session_.start + 1})",
                                 AudioSessions(number))
                view._node(one, f"Frames ({len(report.headed())})", Frames(number, n),
                           folder=False)


def _capabilities(view, parent, voice):
    analysis = view.capture.analysis
    for message in ("GET_CAPS", "CAPS_RESPONSE"):
        packets = sorted(i for i, text in voice.messages.items() if text == message)
        if not packets:
            continue
        rows = [(i, i + 1, _when(view, i), *row) for i in packets
                for row in atvv.capability_fields(att.value_of(analysis.payload(i)))]
        view._node(parent, f"{message} ({len(packets)})",
                   Rows(("Packet", "Timestamp", "Field", "Value", "Raw"), rows), folder=False)


def _events(view, root):
    events = view.capture.analysis.tracker.events
    if not events:
        return
    parent = view._node(root, f"Event Analysis ({len(events)})", _event_rows(view, events))
    for category in ("Connection", "Disconnection", "Pairing", "Authentication", "Encryption",
                     "GATT Events"):
        matching = [e for e in events if e.category == category]
        if matching:
            view._node(parent, f"{category} ({len(matching)})", _event_rows(view, matching),
                       folder=False)
