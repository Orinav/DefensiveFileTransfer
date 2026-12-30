import struct

from protocol import build_file_crc_payload


def check(name, condition):
    if condition:
        print(f"{name}: PASSED")
    else:
        print(f"{name}: FAILED")


def name_field(text):
    # a file name as the client sends it: the text, a null byte, zeros
    return text.encode("ascii").ljust(255, b"\x00")


def test_size_and_values():
    payload = build_file_crc_payload(
        b"\x11" * 16, 112, name_field("a.bin"), 3015617425)
    client_id, size, name, crc = struct.unpack("<16sI255sI", payload)
    check("test_size_and_values",
          len(payload) == 279 and client_id == b"\x11" * 16 and size == 112
          and name == name_field("a.bin") and crc == 3015617425)


def test_numbers_are_little_endian():
    # 0x01020304 is written as 04 03 02 01
    payload = build_file_crc_payload(
        b"\x00" * 16, 1, name_field("a"), 0x01020304)
    check("test_numbers_are_little_endian",
          payload[16:20] == b"\x01\x00\x00\x00"
          and payload[-4:] == b"\x04\x03\x02\x01")


def test_highest_values():
    payload = build_file_crc_payload(
        b"\x00" * 16, 0xFFFFFFFF, name_field("a"), 0xFFFFFFFF)
    check("test_highest_values",
          payload[16:20] == b"\xff" * 4 and payload[-4:] == b"\xff" * 4)


def run(test_function):
    # a test that crashes is reported as FAILED, with the reason
    try:
        test_function()
    except Exception as err:
        print(f"{test_function.__name__}: FAILED, it crashed with "
              f"{type(err).__name__}: {err}")


if __name__ == "__main__":
    run(test_size_and_values)
    run(test_numbers_are_little_endian)
    run(test_highest_values)
