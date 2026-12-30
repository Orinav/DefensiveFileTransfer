import struct

from protocol import build_response, parse_request_header


def check(name, condition):
    if condition:
        print(f"{name}: PASSED")
    else:
        print(f"{name}: FAILED")


def test_parse_request_header():
    # a request header written byte by byte, exactly as a client sends it:
    # 16 bytes Client ID, 1 byte version, 2 bytes code, 4 bytes payload size
    header = (b"\xaa" * 16           # Client ID
              + b"\x03"              # version 3
              + b"\x39\x03"          # code 825 = 0x0339, little-endian
              + b"\xff\x00\x00\x00")  # payload size 255, little-endian
    client_id, version, code, payload_size = parse_request_header(header)
    check("test_parse_request_header",
          client_id == b"\xaa" * 16 and version == 3
          and code == 825 and payload_size == 255)


def test_parse_big_numbers():
    # the highest values of each field, to catch a wrong field size
    header = struct.pack("<16sBHI", b"\x00" * 16, 255, 65535, 4294967295)
    _client_id, version, code, payload_size = parse_request_header(header)
    check("test_parse_big_numbers",
          version == 255 and code == 65535 and payload_size == 4294967295)


def test_parse_wrong_size():
    # a header that is not exactly 23 bytes must raise struct.error
    try:
        parse_request_header(b"\x00" * 22)
        check("test_parse_wrong_size", False)
    except struct.error:
        check("test_parse_wrong_size", True)


def test_build_response():
    # response 1600 with a 16-byte Client ID as its payload
    payload = b"\x11" * 16
    result = build_response(1600, payload)
    expected = (b"\x03"                # server version 3
                + b"\x40\x06"          # code 1600 = 0x0640, little-endian
                + b"\x10\x00\x00\x00"  # payload size 16, little-endian
                + payload)
    check("test_build_response", result == expected)
    if result != expected:
        print("  expected:", expected.hex(" "))
        print("  got:     ", result.hex(" "))


def test_build_empty_response():
    # response 1601 has no payload at all
    result = build_response(1601, b"")
    expected = b"\x03" + b"\x41\x06" + b"\x00\x00\x00\x00"
    check("test_build_empty_response", result == expected)
    if result != expected:
        print("  expected:", expected.hex(" "))
        print("  got:     ", result.hex(" "))


def test_build_then_split():
    # the header of what we build can be taken apart again
    response = build_response(1604, b"abc")
    version, code, size = struct.unpack("<BHI", response[:7])
    check("test_build_then_split",
          version == 3 and code == 1604 and size == 3
          and response[7:] == b"abc")


def run(test_function):
    # a test that crashes is reported as FAILED, with the reason
    try:
        test_function()
    except Exception as err:
        print(f"{test_function.__name__}: FAILED, it crashed with "
              f"{type(err).__name__}: {err}")


if __name__ == "__main__":
    run(test_parse_request_header)
    run(test_parse_big_numbers)
    run(test_parse_wrong_size)
    run(test_build_response)
    run(test_build_empty_response)
    run(test_build_then_split)
