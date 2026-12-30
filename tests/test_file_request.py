import struct

from protocol import MAX_FILE_SIZE, parse_file_request


def check(name, condition):
    if condition:
        print(f"{name}: PASSED")
    else:
        print(f"{name}: FAILED")


def expect_error(name, payload):
    try:
        parse_file_request(payload)
        check(name, False)
    except ValueError:
        check(name, True)


def name_field(text):
    # a file name as the client sends it: the text, a null byte, zeros
    return text.encode("ascii").ljust(255, b"\x00")


def make_payload(content_size, original_size, packet, total, name, content):
    # the payload of request 828, as the client sends it
    fixed = struct.pack("<IIHH255s", content_size, original_size, packet,
                        total, name_field(name))
    return fixed + content


def test_good_request():
    payload = make_payload(32, 20, 2, 3, "a.bin", b"\x07" * 32)
    expected = (32, 20, 2, 3, "a.bin", name_field("a.bin"), b"\x07" * 32)
    check("test_good_request", parse_file_request(payload) == expected)


def test_request_without_content():
    result = parse_file_request(make_payload(0, 0, 1, 1, "a.bin", b""))
    check("test_request_without_content", result[0] == 0 and result[6] == b"")


def test_payload_too_short():
    expect_error("test_empty_payload", b"")
    expect_error("test_payload_266_bytes", b"\x00" * 266)


def test_packet_numbers():
    expect_error("test_packet_zero",
                 make_payload(16, 1, 0, 1, "a.bin", b""))
    expect_error("test_packet_after_the_last",
                 make_payload(16, 1, 4, 3, "a.bin", b""))
    expect_error("test_zero_packets",
                 make_payload(16, 1, 1, 0, "a.bin", b""))
    last = parse_file_request(make_payload(16, 1, 3, 3, "a.bin", b""))
    check("test_the_last_packet_is_allowed", last[2] == 3 and last[3] == 3)


def test_sizes():
    expect_error("test_content_size_too_large",
                 make_payload(MAX_FILE_SIZE + 1, 1, 1, 1, "a.bin", b""))
    expect_error("test_original_size_too_large",
                 make_payload(16, MAX_FILE_SIZE + 1, 1, 1, "a.bin", b""))
    expect_error("test_huge_content_size",
                 make_payload(0xFFFFFFFF, 1, 1, 1, "a.bin", b""))
    exact = parse_file_request(
        make_payload(MAX_FILE_SIZE, 1, 1, 1, "a.bin", b""))
    check("test_exactly_the_limit_is_allowed", exact[0] == MAX_FILE_SIZE)


def test_bad_file_name():
    expect_error("test_path_traversal_name",
                 make_payload(16, 1, 1, 1, "..\\..\\evil.txt", b""))


def run(test_function):
    # a test that crashes is reported as FAILED, with the reason
    try:
        test_function()
    except Exception as err:
        print(f"{test_function.__name__}: FAILED, it crashed with "
              f"{type(err).__name__}: {err}")


if __name__ == "__main__":
    run(test_good_request)
    run(test_request_without_content)
    run(test_payload_too_short)
    run(test_packet_numbers)
    run(test_sizes)
    run(test_bad_file_name)
