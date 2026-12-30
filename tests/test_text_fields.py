from protocol import NAME_SIZE, parse_name, parse_text_field


def check(name, condition):
    if condition:
        print(f"{name}: PASSED")
    else:
        print(f"{name}: FAILED")


def field(text, size=NAME_SIZE):
    # a text field as the client sends it: the text, a null byte, zeros
    return text.encode("ascii").ljust(size, b"\x00")


def expect_text(name, function, argument, expected):
    result = function(argument)
    check(name, result == expected and isinstance(result, str))


def expect_error(name, function, argument):
    try:
        function(argument)
        check(name, False)
    except ValueError:
        check(name, True)


def test_simple_name():
    expect_text("test_simple_name", parse_name, field("Ori"), "Ori")


def test_name_with_space():
    expect_text("test_name_with_space", parse_name,
                field("Michael Jackson"), "Michael Jackson")


def test_longest_name():
    # 254 characters and the null byte fill the whole field
    expect_text("test_longest_name", parse_name,
                b"A" * 254 + b"\x00", "A" * 254)


def test_no_null_terminator():
    # 255 letters and no null byte: the text never ends
    expect_error("test_no_null_terminator", parse_name, b"A" * 255)


def test_empty_name():
    expect_error("test_empty_name", parse_name, b"\x00" * 255)


def test_not_ascii():
    # Hebrew letters (encoded as UTF-8, the default) are not ASCII
    expect_error("test_not_ascii", parse_name,
                 "שלום".encode().ljust(255, b"\x00"))


def test_ascii_boundary():
    # 127 is the last ASCII value, and 128 is the first one that is not
    expect_text("test_ascii_127_is_allowed", parse_name,
                b"a\x7f".ljust(255, b"\x00"), "a\x7f")
    expect_error("test_ascii_128_is_refused", parse_name,
                 b"a\x80".ljust(255, b"\x00"))


def test_field_too_short():
    expect_error("test_field_too_short", parse_name, field("Ori", 100))


def test_field_too_long():
    expect_error("test_field_too_long", parse_name, field("Ori", 300))


def test_other_size():
    # parse_text_field works for any size, not only for names
    expect_text("test_other_size", lambda data: parse_text_field(data, 10),
                field("abc", 10), "abc")
    expect_error("test_other_size_wrong_length",
                 lambda data: parse_text_field(data, 10), field("abc", 11))


def run(test_function):
    # a test that crashes is reported as FAILED, with the reason
    try:
        test_function()
    except Exception as err:
        print(f"{test_function.__name__}: FAILED, it crashed with "
              f"{type(err).__name__}: {err}")


if __name__ == "__main__":
    run(test_simple_name)
    run(test_name_with_space)
    run(test_longest_name)
    run(test_no_null_terminator)
    run(test_empty_name)
    run(test_not_ascii)
    run(test_ascii_boundary)
    run(test_field_too_short)
    run(test_field_too_long)
    run(test_other_size)
