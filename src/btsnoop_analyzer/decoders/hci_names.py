"""Names from the Bluetooth Core Specification (Vol 4 Part E, Vol 1 Part F)."""


def _group(ogf, entries):
    return {(ogf << 10) | ocf: name for ocf, name in entries.items()}


OPCODES = {
    0x0000: "No Operation",
    **_group(0x01, {
        0x01: "Inquiry", 0x02: "Inquiry Cancel", 0x05: "Create Connection", 0x06: "Disconnect",
        0x08: "Create Connection Cancel", 0x09: "Accept Connection Request",
        0x0A: "Reject Connection Request", 0x0B: "Link Key Request Reply",
        0x0C: "Link Key Request Negative Reply", 0x0D: "PIN Code Request Reply",
        0x11: "Authentication Requested", 0x13: "Set Connection Encryption",
        0x19: "Remote Name Request", 0x1B: "Read Remote Supported Features",
        0x1C: "Read Remote Extended Features", 0x1D: "Read Remote Version Information",
        0x28: "Setup Synchronous Connection", 0x29: "Accept Synchronous Connection Request",
        0x2B: "IO Capability Request Reply", 0x2C: "User Confirmation Request Reply"}),
    **_group(0x02, {
        0x03: "Sniff Mode", 0x04: "Exit Sniff Mode", 0x09: "Role Discovery", 0x0B: "Switch Role",
        0x0D: "Write Link Policy Settings", 0x0F: "Write Default Link Policy Settings",
        0x11: "Sniff Subrating"}),
    **_group(0x03, {
        0x01: "Set Event Mask", 0x03: "Reset", 0x05: "Set Event Filter",
        0x0D: "Read Stored Link Key", 0x12: "Delete Stored Link Key", 0x13: "Write Local Name",
        0x14: "Read Local Name", 0x16: "Write Connection Accept Timeout",
        0x18: "Write Page Timeout", 0x1A: "Write Scan Enable", 0x1C: "Write Page Scan Activity",
        0x1E: "Write Inquiry Scan Activity", 0x20: "Write Authentication Enable",
        0x23: "Read Class of Device", 0x24: "Write Class of Device",
        0x25: "Read Voice Setting", 0x26: "Write Voice Setting", 0x33: "Host Buffer Size",
        0x37: "Write Link Supervision Timeout", 0x39: "Read Current IAC LAP",
        0x3A: "Write Current IAC LAP", 0x43: "Write Inquiry Scan Type",
        0x45: "Write Inquiry Mode", 0x47: "Write Page Scan Type",
        0x52: "Write Extended Inquiry Response", 0x56: "Write Simple Pairing Mode",
        0x58: "Read Inquiry Response Transmit Power Level", 0x63: "Set Event Mask Page 2",
        0x6D: "Write LE Host Support", 0x7A: "Write Secure Connections Host Support"}),
    **_group(0x04, {
        0x01: "Read Local Version Information", 0x02: "Read Local Supported Commands",
        0x03: "Read Local Supported Features", 0x04: "Read Local Extended Features",
        0x05: "Read Buffer Size", 0x09: "Read BD_ADDR"}),
    **_group(0x05, {0x03: "Read Link Quality", 0x05: "Read RSSI", 0x08: "Read Encryption Key Size"}),
    **_group(0x08, {
        0x01: "LE Set Event Mask", 0x02: "LE Read Buffer Size",
        0x03: "LE Read Local Supported Features", 0x05: "LE Set Random Address",
        0x06: "LE Set Advertising Parameters", 0x08: "LE Set Advertising Data",
        0x09: "LE Set Scan Response Data", 0x0A: "LE Set Advertising Enable",
        0x0B: "LE Set Scan Parameters", 0x0C: "LE Set Scan Enable", 0x0D: "LE Create Connection",
        0x0E: "LE Create Connection Cancel", 0x0F: "LE Read Filter Accept List Size",
        0x10: "LE Clear Filter Accept List", 0x11: "LE Add Device To Filter Accept List",
        0x12: "LE Remove Device From Filter Accept List", 0x13: "LE Connection Update",
        0x16: "LE Read Remote Features", 0x18: "LE Rand", 0x19: "LE Enable Encryption",
        0x1A: "LE Long Term Key Request Reply", 0x1C: "LE Read Supported States",
        0x22: "LE Set Data Length", 0x23: "LE Read Suggested Default Data Length",
        0x24: "LE Write Suggested Default Data Length",
        0x27: "LE Add Device To Resolving List", 0x28: "LE Remove Device From Resolving List",
        0x29: "LE Clear Resolving List", 0x2A: "LE Read Resolving List Size",
        0x2B: "LE Read Peer Resolvable Address", 0x2C: "LE Read Local Resolvable Address",
        0x2D: "LE Set Address Resolution Enable",
        0x2E: "LE Set Resolvable Private Address Timeout", 0x2F: "LE Read Maximum Data Length",
        0x30: "LE Read PHY", 0x31: "LE Set Default PHY", 0x32: "LE Set PHY",
        0x35: "LE Set Advertising Set Random Address",
        0x36: "LE Set Extended Advertising Parameters", 0x37: "LE Set Extended Advertising Data",
        0x38: "LE Set Extended Scan Response Data", 0x39: "LE Set Extended Advertising Enable",
        0x3A: "LE Read Maximum Advertising Data Length",
        0x3B: "LE Read Number of Supported Advertising Sets", 0x3C: "LE Remove Advertising Set",
        0x3D: "LE Clear Advertising Sets", 0x40: "LE Set Periodic Advertising Enable",
        0x41: "LE Set Extended Scan Parameters", 0x42: "LE Set Extended Scan Enable",
        0x43: "LE Extended Create Connection", 0x4A: "LE Read Periodic Advertiser List Size",
        0x4E: "LE Set Privacy Mode"}),
}

EVENTS = {
    0x01: "Inquiry Complete", 0x02: "Inquiry Result", 0x03: "Connection Complete",
    0x04: "Connection Request", 0x05: "Disconnection Complete", 0x06: "Authentication Complete",
    0x07: "Remote Name Request Complete", 0x08: "Encryption Change",
    0x0B: "Read Remote Supported Features Complete",
    0x0C: "Read Remote Version Information Complete", 0x0E: "Command Complete",
    0x0F: "Command Status", 0x10: "Hardware Error", 0x12: "Role Change",
    0x13: "Number Of Completed Packets", 0x14: "Mode Change", 0x16: "PIN Code Request",
    0x17: "Link Key Request", 0x18: "Link Key Notification", 0x1B: "Max Slots Change",
    0x22: "Inquiry Result with RSSI", 0x23: "Read Remote Extended Features Complete",
    0x2C: "Synchronous Connection Complete", 0x2F: "Extended Inquiry Result",
    0x30: "Encryption Key Refresh Complete", 0x31: "IO Capability Request",
    0x32: "IO Capability Response", 0x33: "User Confirmation Request",
    0x36: "Simple Pairing Complete", 0x3E: "LE Meta", 0xFF: "Vendor Specific",
}

LE_SUBEVENTS = {
    0x01: "LE Connection Complete", 0x02: "LE Advertising Report",
    0x03: "LE Connection Update Complete", 0x04: "LE Read Remote Features Complete",
    0x05: "LE Long Term Key Request", 0x06: "LE Remote Connection Parameter Request",
    0x07: "LE Data Length Change", 0x0A: "LE Enhanced Connection Complete",
    0x0C: "LE PHY Update Complete", 0x0D: "LE Extended Advertising Report",
    0x12: "LE Advertising Set Terminated", 0x13: "LE Scan Request Received",
    0x14: "LE Channel Selection Algorithm",
}

ERROR_CODES = {
    0x00: "Success", 0x01: "Unknown HCI Command", 0x02: "Unknown Connection Identifier",
    0x04: "Page Timeout", 0x05: "Authentication Failure", 0x06: "PIN or Key Missing",
    0x07: "Memory Capacity Exceeded", 0x08: "Connection Timeout",
    0x09: "Connection Limit Exceeded", 0x0B: "Connection Already Exists",
    0x0C: "Command Disallowed", 0x11: "Unsupported Feature or Parameter Value",
    0x12: "Invalid HCI Command Parameters", 0x13: "Remote User Terminated Connection",
    0x14: "Remote Device Terminated: Low Resources",
    0x15: "Remote Device Terminated: Power Off",
    0x16: "Connection Terminated By Local Host", 0x1A: "Unsupported Remote Feature",
    0x1F: "Unspecified Error", 0x22: "LL Response Timeout", 0x28: "Instant Passed",
    0x3B: "Unacceptable Connection Parameters", 0x3D: "Connection Terminated: MIC Failure",
    0x3E: "Connection Failed to be Established",
}


def opcode_name(opcode: int) -> str:
    if opcode >> 10 == 0x3F:
        return f"Vendor Specific 0x{opcode:04X}"
    return OPCODES.get(opcode, f"Unknown Command 0x{opcode:04X}")


def event_name(key: int) -> str:
    """key is the event code, or 0x3E00 | subevent for LE Meta."""
    if key > 0xFF:
        return LE_SUBEVENTS.get(key & 0xFF, f"Unknown LE Subevent 0x{key & 0xFF:02X}")
    return EVENTS.get(key, f"Unknown Event 0x{key:02X}")


def error_name(code: int) -> str:
    return ERROR_CODES.get(code, "Unknown error code")

# Controller manufacturers seen so far; extend only from a supplied list
COMPANIES = {0x0002: "Intel", 0x000A: "Qualcomm (CSR)", 0x000D: "Texas Instruments",
             0x000F: "Broadcom", 0x001D: "Qualcomm", 0x0046: "MediaTek", 0x004C: "Apple",
             0x0059: "Nordic Semiconductor", 0x005D: "Realtek", 0x0075: "Samsung",
             0x00E0: "Google", 0x0211: "Telink"}
