from protocol import parse_public_key_request


def check(name, condition):
    if condition:
        print(f"{name}: PASSED")
    else:
        print(f"{name}: FAILED")


def expect_error(name, payload):
    try:
        parse_public_key_request(payload)
        check(name, False)
    except ValueError:
        check(name, True)


def name_field(text):
    # the name as the client sends it: the text, a null byte, zeros (255 bytes)
    return text.encode("ascii").ljust(255, b"\x00")


def test_good_request():
    key = bytes(range(160))
    name, public_key = parse_public_key_request(name_field("Ori") + key)
    check("test_good_request",
          name == "Ori" and public_key == key and isinstance(name, str))


def test_key_is_not_touched():
    # a key is just bytes: zeros and any other value must come back unchanged
    key = b"\x00" * 80 + b"\xff" * 80
    _name, public_key = parse_public_key_request(name_field("Ori") + key)
    check("test_key_is_not_touched", public_key == key)


def test_payload_too_short():
    key = bytes(160)
    expect_error("test_payload_too_short", name_field("Ori") + key[:159])


def test_payload_too_long():
    key = bytes(160)
    expect_error("test_payload_too_long", name_field("Ori") + key + b"x")


def test_empty_payload():
    expect_error("test_empty_payload", b"")


def test_name_without_null():
    expect_error("test_name_without_null", b"A" * 255 + bytes(160))


def test_empty_name():
    expect_error("test_empty_name", b"\x00" * 255 + bytes(160))


def run(test_function):
    # a test that crashes is reported as FAILED, with the reason
    try:
        test_function()
    except Exception as err:
        print(f"{test_function.__name__}: FAILED, it crashed with "
              f"{type(err).__name__}: {err}")


if __name__ == "__main__":
    run(test_good_request)
    run(test_key_is_not_touched)
    run(test_payload_too_short)
    run(test_payload_too_long)
    run(test_empty_payload)
    run(test_name_without_null)
    run(test_empty_name)
