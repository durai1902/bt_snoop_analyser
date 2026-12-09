"""Device identity facts: where a device says who it is, and how sure we are.

A Fact is one value with its source (the characteristic or HCI event it came
from), the basis that tells how the source was recognised ("confirmed" by
discovery, "carried over" from an earlier connection, "inferred" from the shape
of the value, or "" when the HCI event itself is authoritative) and the packet.
Nothing here depends on Qt or on a particular capture.
"""
from dataclasses import dataclass, field

CONFIRMED, CARRIED, INFERRED = "confirmed", "carried over", "inferred"

GROUPS = ("PnP ID", "Device Information", "Controller Version", "Advertising", "EIR Device ID")

PNP_ID = 0x2A50
SYSTEM_ID = 0x2A23
STRINGS = {0x2A29: "manufacturer name", 0x2A24: "model number", 0x2A25: "serial number",
           0x2A27: "hardware revision", 0x2A26: "firmware revision",
           0x2A28: "software revision"}
STRING_FIELDS = {0x2A29: "Manufacturer Name String", 0x2A24: "Model Number String",
                 0x2A25: "Serial Number String", 0x2A27: "Hardware Revision String",
                 0x2A26: "Firmware Revision String", 0x2A28: "Software Revision String"}
FIXED_LENGTHS = {PNP_ID: 7, SYSTEM_ID: 8}  # characteristics whose size the specification fixes

# LMP / HCI version numbers (Assigned Numbers, Link Manager Protocol version)
VERSIONS = {6: "4.0", 7: "4.1", 8: "4.2", 9: "5.0", 10: "5.1", 11: "5.2", 12: "5.3",
            13: "5.4", 14: "6.0"}
VENDOR_SOURCES = {1: "Bluetooth SIG", 2: "USB Implementer's Forum"}
# Appearance categories (the upper 10 bits of the value); checked against the Bluetooth SIG's
# public assigned_numbers/core/appearance_values.yaml. Only categories 0-16 are listed.
APPEARANCE_CATEGORIES = {0: "Unknown", 1: "Phone", 2: "Computer", 3: "Watch", 4: "Clock",
                         5: "Display", 6: "Remote Control", 7: "Eye-glasses", 8: "Tag",
                         9: "Keyring", 10: "Media Player", 11: "Barcode Scanner",
                         12: "Thermometer", 13: "Heart Rate Sensor", 14: "Blood Pressure",
                         15: "Human Interface Device", 16: "Glucose Meter"}
# names that may legitimately have several values at once
MULTI = {("Advertising", "manufacturer data company")}
# values that change often without the device being a different one
NOT_TRACKED = {"Advertising"}


def version_name(number: int) -> str:
    return f"{number} (Bluetooth {VERSIONS[number]})" if number in VERSIONS else str(number)


def product_version(number: int, raw=True) -> str:
    """Device ID product version 0xJJMN as "JJ.M.N", followed by the raw value."""
    text = f"{(number >> 8) & 0xFF}.{(number >> 4) & 0xF}.{number & 0xF}"
    return f"{text} (0x{number:04X})" if raw else text


def appearance_text(number: int) -> str:
    category = APPEARANCE_CATEGORIES.get(number >> 6)
    return f"0x{number:04X} ({category})" if category else f"0x{number:04X}"


def hex_bytes(raw) -> str:
    return bytes(raw).hex(" ")


@dataclass
class Fact:
    group: str
    name: str
    value: str
    raw: str  # the bytes the value was read from, as hex
    source: str  # "GATT 0x2A50", "Remote Version", "advertising", ...
    basis: str  # confirmed, carried over, inferred, or "" when the event is authoritative
    packet: int  # 0-based index of the first packet that showed this value
    connection: int | None = None
    handle: int | None = None
    number: int | None = None  # numeric value, for filters and the summary
    target: str = ""  # decoded field of the packet that holds the value
    offset: int | None = None  # of the value inside the ATT PDU, when it can be decoded there
    length: int = 0
    repeats: list = field(default_factory=list)  # later packets that showed the same value

    @property
    def tag(self) -> str:
        """Where this value came from, for display next to it."""
        parts = [self.source]
        if self.basis:
            parts.append(self.basis)
        if self.handle is not None:
            parts.append(f"handle 0x{self.handle:04X}")
        parts.append(f"packet {self.packet + 1}")
        return " · ".join(parts)

    def note(self) -> str:
        """Why an inferred or carried-over value is shown, for the tooltip."""
        if self.basis == INFERRED:
            handle = f"Handle 0x{self.handle:04X}" if self.handle is not None else "The handle"
            return (f"{handle} was not discovered in this capture. A 7-byte read with source "
                    "byte 1 or 2 matches the PnP ID format.")
        if self.basis == CARRIED:
            return ("The characteristic was identified from the attribute database of an "
                    "earlier connection to this device, not from discovery on this one.")
        return ""


@dataclass
class Identity:
    facts: list = field(default_factory=list)

    def add(self, fact: Fact) -> bool:
        """Keep a new value; an identical one only records that it was seen again."""
        for old in self.facts:
            if (old.group, old.name, old.value) == (fact.group, fact.name, fact.value):
                if fact.packet != old.packet:
                    old.repeats.append(fact.packet)
                return False
        self.facts.append(fact)
        return True

    def history(self, name, group=None) -> list:
        """Every distinct value of one name, oldest first."""
        return [f for f in self.facts if f.name == name and group in (None, f.group)]

    def groups(self) -> list:
        """(group, latest facts) in display order; groups without facts are left out."""
        result = []
        for group in GROUPS:
            latest = {}
            for f in self.facts:
                if f.group != group:
                    continue
                if (group, f.name) in MULTI:
                    latest[f.name, f.value] = f
                else:
                    latest[f.name] = f
            if latest:
                result.append((group, list(latest.values())))
        return result

    def changed(self, fact) -> int:
        """Number of distinct values of this fact's name (1 when it never changed)."""
        if (fact.group, fact.name) in MULTI:
            return 1
        return len(self.history(fact.name, fact.group))

    def latest(self, name, group):
        found = [f for f in self.facts if f.name == name and f.group == group]
        return found[-1] if found else None

    def summary(self):
        """(vendor ID, product ID, version, "basis, pkt N") of the newest Device ID, or None."""
        for group in ("PnP ID", "EIR Device ID"):
            vendor, product, version = (self.latest(name, group) for name in
                                        ("vendor ID", "product ID", "product version"))
            if vendor and product and version:
                return (vendor.number, product.number, version.number,
                        f"{vendor.basis or 'EIR'}, pkt {vendor.packet + 1}")
        return None


# -- parsing -----------------------------------------------------------------
def company_text(number: int, names: dict) -> str:
    return f"0x{number:04X} {names.get(number, '')}".strip()


def pnp_values(value: bytes, names: dict, wide=False):
    """(name, text, raw bytes, number, decoded field) for a Device ID record.

    The PnP ID characteristic has a one byte vendor ID source (7 bytes in all); the
    Device ID record of an Extended Inquiry Response has a two byte one (8 bytes).
    """
    size = 2 if wide else 1
    if len(value) != 6 + size:
        return []
    source = int.from_bytes(value[:size], "little")
    vendor = int.from_bytes(value[size:size + 2], "little")
    product = int.from_bytes(value[size + 2:size + 4], "little")
    version = int.from_bytes(value[size + 4:size + 6], "little")
    kind = VENDOR_SOURCES.get(source, "reserved")
    return [
        ("vendor ID source", f"{source} ({kind})", value[:size], source, "Vendor ID Source"),
        ("vendor ID", company_text(vendor, names) if source == 1 else f"0x{vendor:04X}",
         value[size:size + 2], vendor, "Vendor ID"),
        ("product ID", f"0x{product:04X}", value[size + 2:size + 4], product, "Product ID"),
        ("product version", product_version(version), value[size + 4:size + 6], version,
         "Product Version"),
    ]


def text_value(raw: bytes) -> str:
    """UTF-8 text without trailing NULs; bytes that are not text are shown as hex."""
    data = bytes(raw).rstrip(b"\0")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return data.hex(" ")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in text):
        return data.hex(" ")
    return text


def system_id_values(value: bytes):
    """Manufacturer-defined identifier (40 bits) and OUI (24 bits) of a System ID."""
    if len(value) != 8:
        return []
    identifier = int.from_bytes(value[:5], "little")
    oui = int.from_bytes(value[5:8], "little")
    return [("system ID identifier", f"0x{identifier:010X}", value[:5], identifier),
            ("system ID OUI", f"0x{oui:06X}", value[5:8], oui)]


def ad_structures(data: bytes):
    """(type, value, offset of the value) for each well-formed AD structure."""
    position = 0
    while position < len(data):
        size = data[position]
        if size == 0 or position + 1 + size > len(data):
            return
        yield data[position + 1], data[position + 2:position + 1 + size], position + 2
        position += 1 + size


def advertising_facts(data: bytes, names: dict):
    """(name, text, raw bytes, number, decoded field) from advertising data."""
    for ad_type, value, _ in ad_structures(data):
        if ad_type == 0x19 and len(value) >= 2:
            number = int.from_bytes(value[:2], "little")
            yield "appearance", appearance_text(number), value[:2], number, "Appearance"
        elif ad_type == 0xFF and len(value) >= 2:
            company = int.from_bytes(value[:2], "little")
            yield ("manufacturer data company", company_text(company, names), value[:2], company,
                   "Manufacturer Specific Data")


def eir_device_id(data: bytes):
    """The Device ID record of an Extended Inquiry Response: (source, vendor, product, version).

    Only EIR type 0x10 here: in LE advertising the same type is the Security Manager TK value.
    """
    for ad_type, value, _ in ad_structures(data):
        if ad_type == 0x10 and len(value) >= 8:
            return value[:8]
    return None


# -- GATT reads --------------------------------------------------------------
def _split_multiple(read, db):
    """(handle, value, offset in the PDU) per handle of a Read Multiple response.

    The response is the values joined without lengths, so it is only split when the
    sizes are certain: a single handle, or fixed-size characteristics plus at most one
    variable one that takes the rest.
    """
    handles, value = read.handles, read.value
    if len(handles) == 1:
        return [(handles[0], value, read.offset)]
    sizes = [FIXED_LENGTHS.get(_number(db, h)) for h in handles]
    unknown = [n for n, size in enumerate(sizes) if size is None]
    rest = len(value) - sum(size or 0 for size in sizes)
    if len(unknown) > 1 or rest < 0 or (not unknown and rest):
        return []
    if unknown:
        sizes[unknown[0]] = rest
    result, position = [], 0
    for handle, size in zip(handles, sizes):
        result.append((handle, value[position:position + size], read.offset + position))
        position += size
    return result


def _number(db, handle):
    """16-bit UUID of a handle as a number; None when unknown or not a 16-bit UUID."""
    uuid = db.resolve(handle)[0] if db else ""
    return int(uuid, 16) if uuid.startswith("0x") and len(uuid) == 6 else None


def read_facts(read, db, names: dict) -> list:
    """Identity facts carried by one observed attribute value.

    `read` has connection, handle(s), value, packet, kind and offset (see
    analysis.gatt.Read); `db` is the peer's attribute database of that connection.
    """
    entries = _split_multiple(read, db) if read.kind == "multiple" else [
        (read.handle, read.value, read.offset)]
    facts = []
    for handle, value, offset in entries:
        number = _number(db, handle)
        known = db.resolve(handle) if db else ("", False)
        attribute = db and (db.attributes.get(handle) or db.inherited.get(handle))
        if attribute and attribute.kind in ("service", "characteristic", "descriptor"):
            continue  # a declaration shares the UUID of what it declares, but not its value
        basis = CARRIED if known[1] else CONFIRMED

        def make(group, name, text, raw, source_number, field_name, at=None, size=None,
                 number_value=None, basis=basis):
            return Fact(group, name, text, bytes(raw).hex(" "), f"GATT 0x{source_number:04X}",
                        basis, read.packet, read.connection, handle, number_value, field_name,
                        None if offset is None or at is None else offset + at, size or len(raw))

        if number == PNP_ID or (not known[0] and read.kind == "read" and len(value) == 7
                                and value[0] in VENDOR_SOURCES):
            inferred = number is None
            for (name, text, raw, n, field_name), at in zip(pnp_values(value, names),
                                                            (0, 1, 3, 5)):
                facts.append(make("PnP ID", name, text, raw, PNP_ID, field_name, at=at,
                                  number_value=n, basis=INFERRED if inferred else basis))
        elif number in STRINGS and value.rstrip(b"\0"):
            facts.append(make("Device Information", STRINGS[number], text_value(value), value,
                              number, STRING_FIELDS[number], at=0))
        elif number == SYSTEM_ID:
            for (name, text, raw, n), at in zip(system_id_values(value), (0, 5)):
                facts.append(make("Device Information", name, text, raw, number, "System ID",
                                  at=at, number_value=n))
    return facts
