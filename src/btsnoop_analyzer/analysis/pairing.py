"""Per-connection pairing summary built from the SMP PDUs."""
from ..decoders import smp


def summary(analysis, number) -> list[tuple[str, str]]:
    """(name, value) rows: negotiated parameters, outcome and encryption state."""
    connection = analysis.tracker.connections[number]
    rows, failure = [], ""
    packets = [i for i, n, _ in analysis.smp_events if n == number]
    for i in packets:
        pdu = analysis.payload(i)
        fields, _ = smp.decode(pdu, 0, len(pdu))
        if pdu[0] in (1, 2):
            side = "initiator" if pdu[0] == 1 else "responder"
            rows += [(f"{side} {f.name}", f.value) for f in fields[1:]]
        elif pdu[0] == 11:
            rows += [(f"security request {f.name}", f.value) for f in fields[1:]]
        elif pdu[0] == 5 and len(fields) > 1:
            failure = f"packet {i + 1}: {fields[1].value}"
    state = {None: "no change seen", True: "on", False: "off"}[connection.encrypted]
    return rows + [("pairing failure", failure or "none seen"), ("encryption", state),
                   ("SMP PDUs", str(len(packets)))]
