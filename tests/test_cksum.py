from cksum import memcrc

# the values that the Linux command "cksum" prints for these contents
LINUX_CKSUM = [
    ("empty", b"", 4294967295),
    ("123456789", b"123456789", 930766865),
    ("hello world", b"hello world\n", 3733384285),
    ("100 KB pattern", bytes(range(256)) * 400, 1102157953),
    ("255 zeros", b"\x00" * 255, 1309196107),
    ("256 zeros", b"\x00" * 256, 4215202376),
    ("64 KB of 0xff", b"\xff" * 65536, 3867075695),
]


def check(name, condition):
    if condition:
        print(f"{name}: PASSED")
    else:
        print(f"{name}: FAILED")


def test_same_values_as_linux_cksum():
    for label, data, expected in LINUX_CKSUM:
        result = memcrc(data)
        check(f"test_linux_cksum_{label}", result == expected)


def test_result_is_a_32_bit_number():
    result = memcrc(b"any data")
    check("test_result_is_a_32_bit_number",
          isinstance(result, int) and 0 <= result <= 0xFFFFFFFF)


def test_the_length_counts():
    # only zeros, but a different length: cksum includes the length
    check("test_the_length_counts",
          memcrc(b"\x00" * 255) != memcrc(b"\x00" * 256))


def test_one_changed_bit_changes_the_result():
    data = bytearray(bytes(range(256)) * 4)
    before = memcrc(bytes(data))
    data[500] ^= 1
    check("test_one_changed_bit_changes_the_result",
          memcrc(bytes(data)) != before)


def run(test_function):
    # a test that crashes is reported as FAILED, with the reason
    try:
        test_function()
    except Exception as err:
        print(f"{test_function.__name__}: FAILED, it crashed with "
              f"{type(err).__name__}: {err}")


if __name__ == "__main__":
    run(test_same_values_as_linux_cksum)
    run(test_result_is_a_32_bit_number)
    run(test_the_length_counts)
    run(test_one_changed_bit_changes_the_result)
