import os

import config

TEST_FILE = config.PORT_FILE_NAME


def check(name, condition):
    if condition:
        print(f"{name}: PASSED")
    else:
        print(f"{name}: FAILED")


def write_port_file(content):
    # writes the content to port.info; None means "no file at all"
    if os.path.isfile(TEST_FILE):
        os.remove(TEST_FILE)
    if content is not None:
        with open(TEST_FILE, "w") as file:
            file.write(content)


def run_case(name, content, expected_port):
    write_port_file(content)
    result = config.read_port()
    check(name, result == expected_port and isinstance(result, int))


if __name__ == "__main__":
    # the test must not damage a real port.info: it stops if one exists
    if os.path.exists(TEST_FILE):
        print(f"Stop: {TEST_FILE} already exists. Move it away and run again.")
    else:
        default = config.DEFAULT_PORT
        run_case("test_good_port", "1234", 1234)
        run_case("test_port_with_new_line", "1234\n", 1234)
        run_case("test_port_with_spaces", "  8080  ", 8080)
        run_case("test_lowest_port", "1", 1)
        run_case("test_highest_port", "65535", 65535)
        run_case("test_missing_file", None, default)
        run_case("test_empty_file", "", default)
        run_case("test_not_a_number", "abc", default)
        run_case("test_decimal_number", "12.5", default)
        run_case("test_zero", "0", default)
        run_case("test_negative", "-5", default)
        run_case("test_too_big", "65536", default)
        run_case("test_huge_number", "99999999999999999999", default)
        if os.path.isfile(TEST_FILE):
            os.remove(TEST_FILE)
        # port.info is a folder: the file cannot be read
        os.mkdir(TEST_FILE)
        check("test_unreadable_file", config.read_port() == default)
        os.rmdir(TEST_FILE)
