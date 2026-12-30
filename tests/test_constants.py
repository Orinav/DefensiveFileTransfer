import protocol

# (name of the constant, the value the assignment requires)
EXPECTED = [
    ("SERVER_VERSION", 3),
    ("REQUEST_REGISTER", 825),
    ("REQUEST_SEND_PUBLIC_KEY", 826),
    ("REQUEST_RECONNECT", 827),
    ("REQUEST_SEND_FILE", 828),
    ("REQUEST_CRC_OK", 900),
    ("REQUEST_CRC_RETRY", 901),
    ("REQUEST_CRC_ABORT", 902),
    ("RESPONSE_REGISTER_OK", 1600),
    ("RESPONSE_REGISTER_FAILED", 1601),
    ("RESPONSE_PUBLIC_KEY_OK", 1602),
    ("RESPONSE_FILE_CRC", 1603),
    ("RESPONSE_ACKNOWLEDGE", 1604),
    ("RESPONSE_RECONNECT_OK", 1605),
    ("RESPONSE_RECONNECT_REJECTED", 1606),
    ("RESPONSE_GENERAL_ERROR", 1607),
    ("CLIENT_ID_SIZE", 16),
    ("NAME_SIZE", 255),
    ("PUBLIC_KEY_SIZE", 160),
    ("FILE_NAME_SIZE", 255),
    ("REQUEST_HEADER_SIZE", 23),
]


def test_values():
    failed = 0
    for name, expected in EXPECTED:
        if not hasattr(protocol, name):
            print(f"MISSING: {name} is not defined in protocol.py")
            failed += 1
            continue
        actual = getattr(protocol, name)
        if actual != expected:
            print(f"WRONG:   {name} = {actual}, should be {expected}")
            failed += 1
    return failed


def test_little_endian():
    failed = 0
    for name in ["REQUEST_HEADER_FORMAT", "RESPONSE_HEADER_FORMAT"]:
        fmt = getattr(protocol, name, "")
        if not fmt.startswith("<"):
            print(f"WRONG:   {name} = {fmt!r}, must start with '<'")
            failed += 1
    return failed


if __name__ == "__main__":
    failures = test_values() + test_little_endian()
    if failures == 0:
        print("All constants are correct: PASSED")
    else:
        print(f"{failures} problem(s) found: FAILED")
