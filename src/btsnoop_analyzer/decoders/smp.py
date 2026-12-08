"""Security Manager Protocol decoding."""
from .builder import Builder
from .field import Truncated

CODES = {
    0x01: "Pairing Request", 0x02: "Pairing Response", 0x03: "Pairing Confirm",
    0x04: "Pairing Random", 0x05: "Pairing Failed", 0x06: "Encryption Information",
    0x07: "Central Identification", 0x08: "Identity Information",
    0x09: "Identity Address Information", 0x0A: "Signing Information", 0x0B: "Security Request",
    0x0C: "Pairing Public Key", 0x0D: "Pairing DHKey Check", 0x0E: "Keypress Notification",
}
IO = {0: "Display Only", 1: "Display Yes/No", 2: "Keyboard Only", 3: "No Input No Output",
      4: "Keyboard Display"}
REASONS = {
    1: "Passkey Entry Failed", 2: "OOB Not Available", 3: "Authentication Requirements",
    4: "Confirm Value Failed", 5: "Pairing Not Supported", 6: "Encryption Key Size",
    7: "Command Not Supported", 8: "Unspecified Reason", 9: "Repeated Attempts",
    10: "Invalid Parameters", 11: "DHKey Check Failed", 12: "Numeric Comparison Failed",
    13: "BR/EDR Pairing In Progress", 14: "Cross-transport Key Derivation Not Allowed",
}


def code_name(code: int) -> str:
    return CODES.get(code, f"Unknown SMP Code 0x{code:02X}")


def auth_text(value: int) -> str:
    flags = ["Bonding" if value & 3 == 1 else "No Bonding"]
    flags += [n for bit, n in ((2, "MITM"), (3, "Secure Connections"), (4, "Keypress"), (5, "CT2"))
              if value >> bit & 1]
    return ", ".join(flags)


def keys_text(value: int) -> str:
    names = ("EncKey", "IdKey", "SignKey", "LinkKey")
    return ", ".join(n for bit, n in enumerate(names) if value >> bit & 1) or "none"


def _hexed(text):
    return lambda n: f"{text(n)} (0x{n:02X})"


def decode(data: bytes, start: int, end: int):
    b = Builder(data, start, end)
    errors = []
    try:
        code = b.uint("Code", 1, _hexed(code_name))
        if code in (1, 2):
            b.uint("IO Capability", 1, _hexed(lambda n: IO.get(n, "Reserved")))
            b.uint("OOB Data Flag", 1)
            b.uint("Authentication Requirements", 1, _hexed(auth_text))
            b.uint("Maximum Encryption Key Size", 1)
            b.uint("Initiator Key Distribution", 1, _hexed(keys_text))
            b.uint("Responder Key Distribution", 1, _hexed(keys_text))
        elif code == 5:
            b.uint("Reason", 1, _hexed(lambda n: REASONS.get(n, "Reserved")))
        elif code == 7:
            b.raw("Encrypted Diversifier", 2, sensitive=True)
            b.raw("Random Number", 8, sensitive=True)
        elif code == 9:
            b.uint("Address Type", 1)
            b.addr("Identity Address")
        elif code == 11:
            b.uint("Authentication Requirements", 1, _hexed(auth_text))
        elif code == 12:
            b.raw("Public Key X", 32)
            b.raw("Public Key Y", 32)
        elif code == 14:
            b.uint("Notification Type", 1)
        else:
            names = {3: "Confirm Value", 4: "Random Value", 6: "Long Term Key",
                     8: "Identity Resolving Key", 10: "Signature Key", 13: "DHKey Check"}
            if code in names:
                b.raw(names[code], 16, sensitive=code in (6, 8, 10))
        if b.remaining:
            b.raw("Remaining Bytes")
    except Truncated as exc:
        errors.append(f"SMP truncated: {exc}")
    return b.fields, errors
