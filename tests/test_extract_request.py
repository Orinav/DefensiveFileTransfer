import struct

from protocol import MAX_PAYLOAD_SIZE, extract_request


def check(name, condition):
    if condition:
        print(f"{name}: PASSED")
    else:
        print(f"{name}: FAILED")


def make_request(code, payload):
    # a request as a client sends it: 23-byte header, then the payload
    header = struct.pack("<16sBHI", b"\xaa" * 16, 3, code, len(payload))
    return header + payload


def test_empty_buffer():
    request, rest = extract_request(b"")
    check("test_empty_buffer", request is None and rest == b"")


def test_half_a_header():
    # only 10 of the 23 header bytes have arrived
    data = make_request(825, b"N" * 255)[:10]
    request, rest = extract_request(data)
    check("test_half_a_header", request is None and rest == data)


def test_header_one_byte_short():
    # 22 bytes: still not a full header
    data = make_request(825, b"N" * 255)[:22]
    request, rest = extract_request(data)
    check("test_header_one_byte_short", request is None and rest == data)


def test_header_without_full_payload():
    # the header is complete, but only 100 of the 255 payload bytes arrived
    data = make_request(825, b"N" * 255)[:23 + 100]
    request, rest = extract_request(data)
    check("test_header_without_full_payload",
          request is None and rest == data)


def test_one_complete_request():
    data = make_request(825, b"N" * 255)
    request, rest = extract_request(data)
    check("test_one_complete_request",
          request == (b"\xaa" * 16, 3, 825, b"N" * 255) and rest == b"")


def test_request_and_part_of_the_next():
    # one full request, then the first 5 bytes of the next one
    second = make_request(900, b"F" * 255)
    data = make_request(825, b"N" * 255) + second[:5]
    request, rest = extract_request(data)
    check("test_request_and_part_of_the_next",
          request is not None and request[2] == 825 and rest == second[:5])


def test_two_requests_in_a_row():
    # two full requests arrived together: take them one after the other
    data = make_request(827, b"A" * 255) + make_request(900, b"B" * 255)
    first, rest = extract_request(data)
    second, rest = extract_request(rest)
    check("test_two_requests_in_a_row",
          first is not None and first[2] == 827 and first[3] == b"A" * 255
          and second is not None and second[2] == 900
          and second[3] == b"B" * 255 and rest == b"")


def test_empty_payload():
    request, rest = extract_request(make_request(900, b""))
    check("test_empty_payload",
          request is not None and request[3] == b"" and rest == b"")


def test_huge_size_is_refused_at_once():
    # only the header arrived, and it claims a 4 GB payload. The server must
    # refuse NOW, and not wait for 4 GB to arrive.
    header = struct.pack("<16sBHI", b"\x00" * 16, 3, 828, 0xFFFFFFFF)
    try:
        extract_request(header)
        check("test_huge_size_is_refused_at_once", False)
    except ValueError:
        check("test_huge_size_is_refused_at_once", True)


def test_size_just_over_the_limit():
    header = struct.pack("<16sBHI", b"\x00" * 16, 3, 828, MAX_PAYLOAD_SIZE + 1)
    try:
        extract_request(header)
        check("test_size_just_over_the_limit", False)
    except ValueError:
        check("test_size_just_over_the_limit", True)


def test_size_exactly_the_limit():
    # exactly the limit is allowed: the server just waits for the payload
    header = struct.pack("<16sBHI", b"\x00" * 16, 3, 828, MAX_PAYLOAD_SIZE)
    request, rest = extract_request(header)
    check("test_size_exactly_the_limit", request is None and rest == header)


def run(test_function):
    # a test that crashes is reported as FAILED, with the reason
    try:
        test_function()
    except Exception as err:
        print(f"{test_function.__name__}: FAILED, it crashed with "
              f"{type(err).__name__}: {err}")


if __name__ == "__main__":
    run(test_empty_buffer)
    run(test_half_a_header)
    run(test_header_one_byte_short)
    run(test_header_without_full_payload)
    run(test_one_complete_request)
    run(test_request_and_part_of_the_next)
    run(test_two_requests_in_a_row)
    run(test_empty_payload)
    run(test_huge_size_is_refused_at_once)
    run(test_size_just_over_the_limit)
    run(test_size_exactly_the_limit)
