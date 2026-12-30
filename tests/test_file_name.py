from protocol import parse_file_name


def check(name, condition):
    if condition:
        print(f"{name}: PASSED")
    else:
        print(f"{name}: FAILED")


def expect_error(name, field_bytes):
    try:
        parse_file_name(field_bytes)
        check(name, False)
    except ValueError:
        check(name, True)


def field(text):
    # a file name as the client sends it: the text, a null byte, zeros
    return text.encode("ascii").ljust(255, b"\x00")


def test_good_names():
    names = ["data.bin", "my_file-1_v2.txt", "A", "report.final.pdf", "a..b",
             "a b", "report, final.pdf", "photo (1).jpg", "a,b"]
    for name in names:
        result = parse_file_name(field(name))
        check(f"test_allowed_{name}",
              result == name and isinstance(result, str))


def test_longest_name():
    # 254 characters and the null byte fill the whole field
    name = "a" * 254
    result = parse_file_name(name.encode() + b"\x00")
    check("test_longest_name", result == name)


def test_path_traversal_names():
    names = ["../secret.txt", "..\\..\\Windows\\x.dll", "folder/file.txt",
             "folder\\file.txt", "C:\\file.txt", "/etc/passwd", "a/",
             "..", ".", ".hidden", "..a", ".pending"]
    for name in names:
        expect_error(f"test_refused_{name}", field(name))


def test_odd_characters():
    names = [" a", "a ", "a.", " ",
             "a:b", "a*b", "a?b", "a<b", "a>b", "a|b", 'a"b',
             "a;b", "a%b", "a\tb", "a\nb", "a\x7fb"]
    for name in names:
        expect_error(f"test_refused_{name!r}", field(name))


def test_not_a_valid_text_field():
    expect_error("test_without_null", b"A" * 255)
    expect_error("test_empty", b"\x00" * 255)
    expect_error("test_hebrew", "שלום".encode().ljust(255, b"\x00"))
    expect_error("test_field_too_short", field("a.bin")[:100])


def run(test_function):
    # a test that crashes is reported as FAILED, with the reason
    try:
        test_function()
    except Exception as err:
        print(f"{test_function.__name__}: FAILED, it crashed with "
              f"{type(err).__name__}: {err}")


if __name__ == "__main__":
    run(test_good_names)
    run(test_longest_name)
    run(test_path_traversal_names)
    run(test_odd_characters)
    run(test_not_a_valid_text_field)
