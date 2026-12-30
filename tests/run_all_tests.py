# Runs every unit test of the server and prints a summary.
import os
import subprocess
import sys

# (test file, how many PASSED lines it should print)
EXPECTED = [
    ("test_config.py", 14),
    ("test_constants.py", 1),
    ("test_headers.py", 6),
    ("test_extract_request.py", 11),
    ("test_text_fields.py", 12),
    ("test_public_key_request.py", 7),
    ("test_file_name.py", 42),
    ("test_file_request.py", 13),
    ("test_file_crc_payload.py", 3),
    ("test_crypto.py", 16),
    ("test_clients.py", 25),
    ("test_cksum.py", 10),
    ("test_server_basics.py", 11),
    ("test_server_register.py", 15),
    ("test_server_files.py", 25),
]

TEST_TIMEOUT_SECONDS = 120   # test_crypto.py creates RSA keys: a few seconds

TESTS_FOLDER = os.path.dirname(os.path.abspath(__file__))
SERVER_FOLDER = os.path.join(os.path.dirname(TESTS_FOLDER), "server")

# the server's files, checked with flake8 and ruff
SUBMITTED_FILES = ["config.py", "protocol.py", "crypto.py", "clients.py",
                   "cksum.py", "server.py"]


def run_test_file(file_name):
    # returns (number of PASSED lines, list of lines that show a problem)
    environment = dict(os.environ, PYTHONPATH=SERVER_FOLDER)
    passed = 0
    problems = []
    try:
        result = subprocess.run([sys.executable, file_name], check=False,
                                cwd=TESTS_FOLDER, env=environment,
                                capture_output=True, text=True,
                                timeout=TEST_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        problems.append("the test did not finish in time")
        return passed, problems
    for line in result.stdout.splitlines():
        is_problem = (": FAILED" in line or "MISSING" in line
                      or "WRONG" in line or line.startswith("Stop"))
        if ": PASSED" in line:
            passed += 1
        elif is_problem:
            problems.append(line)
    if result.stderr.strip() != "":
        last_error_line = result.stderr.strip().splitlines()[-1]
        problems.append("error: " + last_error_line)
    return passed, problems


def run_lint_tool(tool_name, command):
    # runs flake8 or ruff; returns a short text about the result
    result = subprocess.run(command, check=False, capture_output=True,
                            text=True, cwd=SERVER_FOLDER)
    if "No module named" in result.stderr:
        return tool_name + ": not installed, skipped"
    if result.returncode == 0:
        return tool_name + ": clean"
    return tool_name + ": PROBLEMS\n" + result.stdout + result.stderr


def main():
    all_ok = True
    total_passed = 0
    for file_name, expected_count in EXPECTED:
        if not os.path.exists(os.path.join(TESTS_FOLDER, file_name)):
            print(f"{file_name}: MISSING FILE")
            all_ok = False
            continue
        passed, problems = run_test_file(file_name)
        total_passed += passed
        if passed == expected_count and len(problems) == 0:
            status = "OK"
        else:
            status = "PROBLEM"
            all_ok = False
        print(f"{file_name:30s} {passed:3d} PASSED "
              f"(expected {expected_count})  {status}")
        for problem in problems:
            print("      " + problem)

    print()
    print(f"Total PASSED lines: {total_passed}")
    print()
    for file_name in SUBMITTED_FILES:
        if not os.path.exists(os.path.join(SERVER_FOLDER, file_name)):
            print(f"{file_name}: MISSING FILE (not checked by the linters)")
            all_ok = False
    print(run_lint_tool("flake8", [sys.executable, "-m", "flake8"]
                        + SUBMITTED_FILES))
    print(run_lint_tool("ruff", [sys.executable, "-m", "ruff", "check"]
                        + SUBMITTED_FILES))

    print()
    if all_ok:
        print("ALL TESTS OK")
    else:
        print("SOME TESTS FAILED")


if __name__ == "__main__":
    main()
