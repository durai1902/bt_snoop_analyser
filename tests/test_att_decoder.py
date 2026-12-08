from btsnoop_analyzer.decoders import att, smp


def values(module, hex_text):
    data = bytes.fromhex(hex_text)
    fields, errors = module.decode(data, 0, len(data))
    return {f.name: f for f in fields}, errors


def test_error_response():
    fields, errors = values(att, "010a0300" + "05")
    assert not errors
    assert fields["Error Code"].value.startswith("Insufficient Authentication")
    assert att.handle_of(bytes.fromhex("010a030005")) == 3


def test_read_by_type_bad_entry_length():
    assert values(att, "0900aa")[1]


def test_pairing_request_and_keys():
    fields, errors = values(smp, "0103000d100707")
    assert not errors
    assert fields["IO Capability"].value.startswith("No Input No Output")
    assert fields["Authentication Requirements"].value.startswith(
        "Bonding, MITM, Secure Connections")
    assert values(smp, "08" + "11" * 16)[0]["Identity Resolving Key"].sensitive
    assert values(smp, "0504")[0]["Reason"].value.startswith("Confirm Value Failed")
