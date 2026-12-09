"""Declarative parameter layouts: (field name, size in bytes, kind).

Kinds: u unsigned, status, reason, handle, opcode, addr, key, name, rssi,
interval (1.25 ms), slot (0.625 ms), timeout (10 ms), bytes. Size 0 means "rest".
"""
STATUS = ("Status", 1, "status")
HANDLE = ("Connection Handle", 2, "handle")
PEER = (("Peer Address Type", 1, "u"), ("Peer Address", 6, "addr"))
TIMING = (("Connection Interval", 2, "interval"), ("Peripheral Latency", 2, "u"),
          ("Supervision Timeout", 2, "timeout"))
UPDATE = (("Interval Min", 2, "interval"), ("Interval Max", 2, "interval"),
          ("Max Latency", 2, "u"), ("Supervision Timeout", 2, "timeout"),
          ("Min CE Length", 2, "slot"), ("Max CE Length", 2, "slot"))

COMMANDS = {
    0x0406: (HANDLE, ("Reason", 1, "reason")),
    0x041D: (HANDLE,),
    0x080F: (("Link Policy Settings", 2, "u"),),
    0x0C01: (("Event Mask", 8, "bytes"),),
    0x0C13: (("Local Name", 248, "name"),),
    0x0C18: (("Page Timeout", 2, "slot"),),
    0x0C1A: (("Scan Enable", 1, "u"),),
    0x0C24: (("Class of Device", 3, "u"),),
    0x1405: (HANDLE,),
    0x2001: (("LE Event Mask", 8, "bytes"),),
    0x2005: (("Random Address", 6, "addr"),),
    0x200C: (("Scan Enable", 1, "u"), ("Filter Duplicates", 1, "u")),
    0x2011: (("Address Type", 1, "u"), ("Address", 6, "addr")),
    0x2012: (("Address Type", 1, "u"), ("Address", 6, "addr")),
    0x2013: (HANDLE, *UPDATE),
    0x2016: (HANDLE,),
    0x2019: (HANDLE, ("Random Number", 8, "key"), ("Encrypted Diversifier", 2, "key"),
             ("Long Term Key", 16, "key")),
    0x201A: (HANDLE, ("Long Term Key", 16, "key")),
    0x2022: (HANDLE, ("TX Octets", 2, "u"), ("TX Time (us)", 2, "u")),
    0x2027: (*PEER, ("Peer IRK", 16, "key"), ("Local IRK", 16, "key")),
    0x2035: (("Advertising Handle", 1, "u"), ("Random Address", 6, "addr")),
    0x203C: (("Advertising Handle", 1, "u"),),
    0x2042: (("Enable", 1, "u"), ("Filter Duplicates", 1, "u"), ("Duration", 2, "u"),
             ("Period", 2, "u")),
    0x204E: (*PEER, ("Privacy Mode", 1, "u")),
}

# Command Complete return parameters
RETURNS = {
    0x0C14: (STATUS, ("Local Name", 248, "name")),
    0x1001: (STATUS, ("HCI Version", 1, "u"), ("HCI Revision", 2, "u"), ("LMP Version", 1, "u"),
             ("Company Identifier", 2, "u"), ("LMP Subversion", 2, "u")),
    0x1005: (STATUS, ("ACL Packet Length", 2, "u"), ("SCO Packet Length", 1, "u"),
             ("Total ACL Packets", 2, "u"), ("Total SCO Packets", 2, "u")),
    0x1009: (STATUS, ("BD_ADDR", 6, "addr")),
    0x1405: (STATUS, HANDLE, ("RSSI", 1, "rssi")),
    0x2002: (STATUS, ("LE ACL Packet Length", 2, "u"), ("Total LE ACL Packets", 1, "u")),
}

EVENTS = {
    0x03: (STATUS, HANDLE, ("BD_ADDR", 6, "addr"), ("Link Type", 1, "u"),
           ("Encryption Enabled", 1, "u")),
    0x04: (("BD_ADDR", 6, "addr"), ("Class of Device", 3, "u"), ("Link Type", 1, "u")),
    0x05: (STATUS, HANDLE, ("Reason", 1, "reason")),
    0x06: (STATUS, HANDLE),
    0x08: (STATUS, HANDLE, ("Encryption Enabled", 1, "u")),
    0x0C: (STATUS, HANDLE, ("Version", 1, "u"), ("Company Identifier", 2, "u"),
           ("Subversion", 2, "u")),
    0x30: (STATUS, HANDLE),
}

LE_EVENTS = {
    0x01: (STATUS, HANDLE, ("Role", 1, "u"), *PEER, *TIMING, ("Central Clock Accuracy", 1, "u")),
    0x03: (STATUS, HANDLE, *TIMING),
    0x04: (STATUS, HANDLE, ("LE Features", 8, "bytes")),
    0x05: (HANDLE, ("Random Number", 8, "key"), ("Encrypted Diversifier", 2, "key")),
    0x07: (HANDLE, ("Max TX Octets", 2, "u"), ("Max TX Time (us)", 2, "u"),
           ("Max RX Octets", 2, "u"), ("Max RX Time (us)", 2, "u")),
    0x0A: (STATUS, HANDLE, ("Role", 1, "u"), *PEER, ("Local Resolvable Address", 6, "addr"),
           ("Peer Resolvable Address", 6, "addr"), *TIMING, ("Central Clock Accuracy", 1, "u")),
    0x0C: (STATUS, HANDLE, ("TX PHY", 1, "u"), ("RX PHY", 1, "u")),
}

# Extended Inquiry Result up to the EIR data
INQUIRY_RESULT_EIR = (("Number of Responses", 1, "u"), ("BD_ADDR", 6, "addr"),
                      ("Page Scan Repetition Mode", 1, "u"), ("Reserved", 1, "u"),
                      ("Class of Device", 3, "u"), ("Clock Offset", 2, "u"), ("RSSI", 1, "rssi"))
