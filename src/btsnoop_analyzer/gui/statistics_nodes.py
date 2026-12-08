"""The Statistics tree branch."""
from ..core.timestamps import format_timestamp
from .content import Listing, Rows, pairs


def build(view, root):
    statistics, capture = view.statistics, view.capture
    if not len(capture):
        return
    stamps = capture.reader.timestamps

    def rows(method, label):
        table = statistics.table(getattr(statistics, method)(), label,
                                 lambda i: format_timestamp(stamps[i], view.options.local_time))
        return Rows(table.headers, table.rows)

    parent = view._node(root, "Statistics")
    for title, children in (
            ("Packet Distribution", (("HCI Packet Types", "hci_types", "HCI type"),
                                     ("Packet Sizes", "packet_sizes", "Size"))),
            ("Protocol Distribution", (("Protocols", "protocols", "Protocol"),
                                       ("ATT Operations", "att_opcodes", "ATT opcode"))),
            ("Device Statistics", (("Traffic by Device", "device_traffic", "Device"),)),
            ("Connection Statistics", (("Traffic by Connection", "connections", "Connection"),))):
        content = [(label, rows(method, column)) for label, method, column in children]
        content = [(label, table) for label, table in content if table.rows]
        if not content:
            continue
        node = view._node(parent, title, content[0][1])
        for label, table in content:
            view._node(node, label, table, folder=False)

    rates = statistics.rates(1.0)
    packets = rates.packets_in + rates.packets_out
    octets = rates.bytes_in + rates.bytes_out
    duration = capture.duration
    summary = [("interval", f"{rates.interval:g} s"),
               ("peak packets/s", f"{packets.max():g} at {rates.time[packets.argmax()]:.0f} s"),
               ("peak bytes/s", f"{octets.max():g} at {rates.time[octets.argmax()]:.0f} s")]
    if duration > 0:
        summary += [("mean packets/s", f"{len(capture) / duration:.1f}"),
                    ("mean bytes/s", f"{statistics.lengths.sum() / duration:.0f}")]
    view._node(parent, "Traffic Rate", Listing(pairs(summary)), folder=False)
