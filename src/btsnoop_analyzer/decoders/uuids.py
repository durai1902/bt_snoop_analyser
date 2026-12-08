"""Curated subset of the Bluetooth SIG assigned numbers. Unknown UUIDs are shown as-is."""

BASE_SUFFIX = "-0000-1000-8000-00805F9B34FB"

SERVICES = {
    0x1800: "Generic Access", 0x1801: "Generic Attribute", 0x1802: "Immediate Alert",
    0x1803: "Link Loss", 0x1804: "Tx Power", 0x1805: "Current Time", 0x1808: "Glucose",
    0x1809: "Health Thermometer", 0x180A: "Device Information", 0x180D: "Heart Rate",
    0x180F: "Battery", 0x1810: "Blood Pressure", 0x1812: "Human Interface Device",
    0x1813: "Scan Parameters", 0x1816: "Cycling Speed and Cadence", 0x181A: "Environmental Sensing",
    0x181C: "User Data", 0x1843: "Audio Input Control", 0x1844: "Volume Control",
    0x184E: "Audio Stream Control", 0x184F: "Broadcast Audio Scan",
    0x1850: "Published Audio Capabilities", 0xFE59: "Nordic DFU",
}
CHARACTERISTICS = {
    0x2A00: "Device Name", 0x2A01: "Appearance", 0x2A02: "Peripheral Privacy Flag",
    0x2A04: "Peripheral Preferred Connection Parameters", 0x2A05: "Service Changed",
    0x2A06: "Alert Level", 0x2A07: "Tx Power Level", 0x2A19: "Battery Level",
    0x2A23: "System ID", 0x2A24: "Model Number String", 0x2A25: "Serial Number String",
    0x2A26: "Firmware Revision String", 0x2A27: "Hardware Revision String",
    0x2A28: "Software Revision String", 0x2A29: "Manufacturer Name String",
    0x2A2B: "Current Time", 0x2A37: "Heart Rate Measurement", 0x2A4A: "HID Information",
    0x2A4B: "Report Map", 0x2A4C: "HID Control Point", 0x2A4D: "Report",
    0x2A4E: "Protocol Mode", 0x2A50: "PnP ID", 0x2AA6: "Central Address Resolution",
    0x2AC9: "Resolvable Private Address Only", 0x2B29: "Client Supported Features",
    0x2B2A: "Database Hash", 0x2B3A: "Server Supported Features",
}
DECLARATIONS = {
    0x2800: "Primary Service", 0x2801: "Secondary Service", 0x2802: "Include",
    0x2803: "Characteristic",
}
DESCRIPTORS = {
    0x2900: "Characteristic Extended Properties", 0x2901: "Characteristic User Description",
    0x2902: "Client Characteristic Configuration", 0x2903: "Server Characteristic Configuration",
    0x2904: "Characteristic Presentation Format", 0x2905: "Characteristic Aggregate Format",
    0x2907: "External Report Reference", 0x2908: "Report Reference",
}
NAMES_16 = {**SERVICES, **CHARACTERISTICS, **DECLARATIONS, **DESCRIPTORS}
NAMES_128 = {
    "AB5E0001-5A21-4F05-BC7D-AF01F617B664": "ATV Voice Service",
    "AB5E0002-5A21-4F05-BC7D-AF01F617B664": "ATV Voice TX",
    "AB5E0003-5A21-4F05-BC7D-AF01F617B664": "ATV Voice Audio",
    "AB5E0004-5A21-4F05-BC7D-AF01F617B664": "ATV Voice Control",
}


def uuid_text(raw: bytes) -> str:
    """Little-endian 2, 4 or 16 byte UUID to canonical text."""
    h = raw[::-1].hex().upper()
    if len(raw) != 16:
        return f"0x{h}"
    text = f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"
    if text.endswith(BASE_SUFFIX) and text.startswith("0000"):
        return f"0x{text[4:8]}"
    return text


def uuid_name(uuid: str) -> str:
    """Name for a canonical UUID string, or "" when unknown."""
    if uuid.startswith("0x") and len(uuid) == 6:
        return NAMES_16.get(int(uuid, 16), "")
    return NAMES_128.get(uuid, "")


def describe(uuid: str) -> str:
    name = uuid_name(uuid)
    return f"{uuid} ({name})" if name else uuid
