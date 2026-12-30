# End-to-end tests: runs the real C++ client (.exe) against the real
# Python server, and against small fake servers.
# Usage: python test_end_to_end.py <path of the client .exe>
import base64
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

# The client .exe. Change this if yours is somewhere else (or pass the path
# as the first argument when running this file).
CLIENT_EXE = r"C:\Projects\DefensiveClient\x64\Debug\DefensiveClient.exe"

TESTS_FOLDER = os.path.dirname(os.path.abspath(__file__))
SERVER_FOLDER = os.path.join(os.path.dirname(TESTS_FOLDER), "server")
CLIENT_TIMEOUT = 120

results = []


def new_port():
    # A port that is free right now (the system picks it).
    finder = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    finder.bind(("127.0.0.1", 0))
    port = finder.getsockname()[1]
    finder.close()
    return port


def find_client_exe():
    if len(sys.argv) > 1:
        return sys.argv[1]
    if os.path.isfile(CLIENT_EXE):
        return CLIENT_EXE
    projects = r"C:\Projects\DefensiveClient\x64"
    if os.path.isdir(projects):
        for folder, _subfolders, files in os.walk(projects):
            for name in files:
                if name.lower().endswith(".exe"):
                    return os.path.join(folder, name)
    return None


# ---------------------------------------------------------------- helpers

class Failed(Exception):
    pass


def check(condition, message):
    if not condition:
        raise Failed(message)


def run_test(name, function):
    start = time.time()
    try:
        function()
        results.append((name, True, ""))
        print(f"{name}: PASSED ({time.time() - start:.1f}s)")
    except Failed as err:
        results.append((name, False, str(err)))
        print(f"{name}: FAILED - {err}")
    except Exception as err:
        results.append((name, False, f"{type(err).__name__}: {err}"))
        print(f"{name}: FAILED - {type(err).__name__}: {err}")


class ServerProcess:
    # The real server.py, running in its own temporary folder.

    def __init__(self, root, wrong_cksum=False):
        self.port = new_port()
        self.folder = tempfile.mkdtemp(prefix="server_", dir=root)
        with open(os.path.join(self.folder, "port.info"), "w") as file:
            file.write(str(self.port))
        if wrong_cksum:
            code = ("import sys\n"
                    f"sys.path.insert(0, {SERVER_FOLDER!r})\n"
                    "import server\n"
                    "server.memcrc = lambda data: 12345\n"
                    "server.main()\n")
            command = [sys.executable, "-u", "-c", code]
        else:
            command = [sys.executable, "-u",
                       os.path.join(SERVER_FOLDER, "server.py")]
        self.log_path = os.path.join(self.folder, "server_output.txt")
        self.log_file = open(self.log_path, "w")
        self.process = subprocess.Popen(command, cwd=self.folder,
                                        stdout=self.log_file,
                                        stderr=subprocess.STDOUT)
        self.wait_until_listening()

    def wait_until_listening(self):
        for _attempt in range(100):
            try:
                probe = socket.create_connection(("127.0.0.1", self.port),
                                                 timeout=1)
                probe.close()
                return
            except OSError:
                time.sleep(0.1)
        raise Failed("the server did not start")

    def output(self):
        self.log_file.flush()
        with open(self.log_path) as file:
            return file.read()

    def saved_file(self, client_id_hex, name):
        return os.path.join(self.folder, "received_files", client_id_hex,
                            name)

    def stop(self):
        self.process.terminate()
        self.process.wait(timeout=10)
        self.log_file.close()


def make_client(root, name="Ori", port=None, files=None, transfer=None):
    # A folder for one client, with its transfer.json and its files.
    folder = tempfile.mkdtemp(prefix="client_", dir=root)
    if files is None:
        files = {"data.bin": os.urandom(100 * 1024)}
    for file_name in files:
        path = os.path.join(folder, file_name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as file:
            file.write(files[file_name])
    if transfer is None:
        transfer = {"server": {"ip": "127.0.0.1", "port": port,
                               "client": name},
                    "files": list(files)}
    if transfer != "no file":
        with open(os.path.join(folder, "transfer.json"), "w",
                  encoding="utf-8") as file:
            if isinstance(transfer, str):
                file.write(transfer)
            else:
                json.dump(transfer, file, ensure_ascii=False)
    return folder


def run_client(folder):
    completed = subprocess.run([CLIENT, ], cwd=folder,
                               capture_output=True, timeout=CLIENT_TIMEOUT)
    output = (completed.stdout.decode("utf-8", "replace")
              + completed.stderr.decode("utf-8", "replace"))
    return completed.returncode, output


def read_me_info(folder):
    with open(os.path.join(folder, "me.info")) as file:
        return file.read().split("\n")


def client_id_hex(folder):
    return read_me_info(folder)[1]


def same_content(path_a, path_b):
    with open(path_a, "rb") as file_a:
        with open(path_b, "rb") as file_b:
            return file_a.read() == file_b.read()


def expect_success(code, output, names):
    check(code == 0, f"exit code {code}, output: {output.strip()}")
    check("Fatal" not in output, f"unexpected Fatal: {output.strip()}")
    for name in names:
        check(f"Sent and verified: {name}" in output,
              f"no 'Sent and verified: {name}' in: {output.strip()}")
    check("All the files were sent and verified" in output,
          "no final success line")


def expect_fatal(code, output, words=""):
    check(code == 1, f"exit code {code} (expected 1), output: "
          f"{output.strip()}")
    check("Fatal:" in output, f"no 'Fatal:' in: {output.strip()}")
    check(words.lower() in output.lower(),
          f"'{words}' not in: {output.strip()}")


def expect_skipped(code, output, name, summary):
    check(code == 1, f"exit code {code} (expected 1)")
    check("Fatal" not in output, f"unexpected Fatal: {output.strip()}")
    check(f"Skipped: {name}" in output, f"{name} was not skipped")
    check(summary in output, f"'{summary}' not in: {output.strip()}")


def expect_saved(server, folder, names):
    id_hex = client_id_hex(folder)
    for name in names:
        saved = server.saved_file(id_hex, os.path.basename(name))
        check(os.path.isfile(saved), f"the server did not save {name}")
        check(same_content(saved, os.path.join(folder, name)),
              f"the saved {name} is different from the original")


# ---------------------------------------------------------------- fake servers

class FakeServer:
    # Accepts one client and answers each request with handler(code, payload).
    # handler returns bytes to send, None to send nothing, or "close".

    def __init__(self, handler):
        self.port = new_port()
        self.handler = handler
        self.codes = []
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind(("127.0.0.1", self.port))
        self.listener.listen()
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def receive_exactly(self, conn, size):
        data = b""
        while len(data) < size:
            piece = conn.recv(size - len(data))
            if not piece:
                return None
            data += piece
        return data

    def serve(self):
        conn, _address = self.listener.accept()
        try:
            while True:
                header = self.receive_exactly(conn, 23)
                if header is None:
                    break
                _id, _version, code, size = struct.unpack("<16sBHI", header)
                payload = self.receive_exactly(conn, size)
                if payload is None:
                    break
                self.codes.append(code)
                answer = self.handler(code, payload)
                if answer == "close":
                    break
                if answer is not None:
                    conn.sendall(answer)
        except OSError:
            pass
        conn.close()
        self.listener.close()


def response(code, payload=b""):
    return struct.pack("<BHI", 3, code, len(payload)) + payload


# ---------------------------------------------------------------- the tests

def main_tests(root):
    server = ServerProcess(root)
    port = server.port
    shared = {}

    def register_and_send():
        files = {"data.bin": os.urandom(100 * 1024),
                 "notes.txt": b"Two lines of text.\r\nThe second line.\n"}
        folder = make_client(root, "Ori", port, files)
        code, output = run_client(folder)
        expect_success(code, output, files)
        check("Registered as Ori" in output, "no 'Registered as Ori'")
        expect_saved(server, folder, files)
        shared["ori"] = folder

    def me_info_format():
        lines = read_me_info(shared["ori"])
        check(len(lines) == 4 and lines[3] == "",
              f"me.info should be exactly 3 lines, got {lines[:4]}")
        check(lines[0] == "Ori", f"line 1 is {lines[0]!r}")
        check(len(lines[1]) == 32, f"the ID has {len(lines[1])} characters")
        for character in lines[1]:
            check(character in "0123456789abcdef",
                  f"the ID is not lowercase hex: {lines[1]}")
        base64.b64decode(lines[2], validate=True)
        with open(os.path.join(shared["ori"], "priv.key")) as file:
            check(file.read().strip() == lines[2],
                  "priv.key is not the key in me.info")

    def reconnect():
        old_id = client_id_hex(shared["ori"])
        code, output = run_client(shared["ori"])
        expect_success(code, output, ["data.bin", "notes.txt"])
        check("Reconnected as Ori" in output, "no 'Reconnected as Ori'")
        check(client_id_hex(shared["ori"]) == old_id, "the ID changed")
        check("Reconnected: Ori" in server.output(), "server didn't log it")

    def name_taken():
        folder = make_client(root, "Ori", port)
        code, output = run_client(folder)
        expect_fatal(code, output, "refused")
        check(not os.path.exists(os.path.join(folder, "me.info")),
              "me.info was written after a failed registration")

    def empty_file():
        folder = make_client(root, "EmptyFile", port, {"empty.bin": b""})
        code, output = run_client(folder)
        expect_success(code, output, ["empty.bin"])
        expect_saved(server, folder, ["empty.bin"])

    def packet_boundaries():
        files = {"a65535.bin": os.urandom(65535),
                 "b65536.bin": os.urandom(65536),
                 "c131071.bin": os.urandom(131071),
                 "d131072.bin": os.urandom(131072)}
        folder = make_client(root, "Boundaries", port, files)
        code, output = run_client(folder)
        expect_success(code, output, files)
        expect_saved(server, folder, files)

    def big_file():
        files = {"big.bin": os.urandom(5 * 1024 * 1024)}
        folder = make_client(root, "BigFile", port, files)
        code, output = run_client(folder)
        expect_success(code, output, files)
        expect_saved(server, folder, files)

    def paths():
        folder = make_client(root, "Paths", port,
                             {os.path.join("sub", "inner.bin"): b"inner",
                              "outer.bin": b"outer"})
        absolute = os.path.join(folder, "outer.bin")
        transfer = {"server": {"ip": "127.0.0.1", "port": port,
                               "client": "Paths"},
                    "files": ["sub/inner.bin", absolute]}
        with open(os.path.join(folder, "transfer.json"), "w") as file:
            json.dump(transfer, file)
        code, output = run_client(folder)
        expect_success(code, output, ["sub/inner.bin", absolute])
        id_hex = client_id_hex(folder)
        check(os.path.isfile(server.saved_file(id_hex, "inner.bin")),
              "inner.bin was not saved under its own name")
        check(os.path.isfile(server.saved_file(id_hex, "outer.bin")),
              "outer.bin was not saved under its own name")

    def many_files():
        files = {}
        for number in range(1, 11):
            files[f"file{number}.bin"] = os.urandom(1000 * number)
        folder = make_client(root, "ManyFiles", port, files)
        code, output = run_client(folder)
        expect_success(code, output, files)
        expect_saved(server, folder, files)

    def three_clients_at_once():
        folders = []
        for number in range(1, 4):
            files = {f"parallel{number}.bin": os.urandom(300 * 1024)}
            folders.append((make_client(root, f"Parallel{number}", port,
                                        files), files))
        processes = []
        for folder, _files in folders:
            processes.append(subprocess.Popen([CLIENT], cwd=folder,
                                              stdout=subprocess.PIPE,
                                              stderr=subprocess.STDOUT))
        for index in range(len(processes)):
            out, _ = processes[index].communicate(timeout=CLIENT_TIMEOUT)
            output = out.decode("utf-8", "replace")
            expect_success(processes[index].returncode, output,
                           folders[index][1])
            expect_saved(server, folders[index][0], folders[index][1])

    def name_of_100_characters():
        folder = make_client(root, "N" * 100, port, {"x.bin": b"x"})
        code, output = run_client(folder)
        expect_success(code, output, ["x.bin"])

    def name_of_101_characters():
        folder = make_client(root, "M" * 101, port, {"x.bin": b"x"})
        code, output = run_client(folder)
        expect_fatal(code, output, "longer than 100")
        check(not os.path.exists(os.path.join(folder, "me.info")),
              "me.info was written")

    def bad_transfer(transfer, words, name):
        def test():
            folder = make_client(root, name, port, transfer=transfer)
            code, output = run_client(folder)
            expect_fatal(code, output, words)
        return test

    def good(**changes):
        transfer = {"server": {"ip": "127.0.0.1", "port": port,
                               "client": "Bad"},
                    "files": ["data.bin"]}
        for key in changes:
            if key in ("ip", "port", "client"):
                if changes[key] == "remove":
                    del transfer["server"][key]
                else:
                    transfer["server"][key] = changes[key]
            elif changes[key] == "remove":
                del transfer[key]
            else:
                transfer[key] = changes[key]
        return transfer

    def missing_file_in_list():
        folder = make_client(root, "MissingFile", port, {"here.bin": b"1"},
                             transfer={"server": {"ip": "127.0.0.1",
                                                  "port": port,
                                                  "client": "MissingFile"},
                                       "files": ["not_here.bin"]})
        code, output = run_client(folder)
        expect_skipped(code, output, "not_here.bin", "1 of 1 files failed")

    def legal_file_name(file_name, client_name):
        def test():
            folder = make_client(root, client_name, port,
                                 {file_name: b"data"})
            code, output = run_client(folder)
            expect_success(code, output, [file_name])
            expect_saved(server, folder, [file_name])
        return test

    def illegal_file_name(file_name, client_name):
        def test():
            folder = make_client(root, client_name, port,
                                 {file_name: b"data"})
            code, output = run_client(folder)
            expect_skipped(code, output, file_name, "1 of 1 files failed")
        return test

    def bad_files_do_not_stop_the_others():
        files = {"first.bin": b"first", "bad;name.txt": b"bad",
                 "last.bin": b"last"}
        folder = make_client(root, "Batch", port, files,
                             {"server": {"ip": "127.0.0.1", "port": port,
                                         "client": "Batch"},
                              "files": ["first.bin", "bad;name.txt",
                                        "missing.bin", "last.bin"]})
        code, output = run_client(folder)
        expect_skipped(code, output, "bad;name.txt", "2 of 4 files failed")
        expect_skipped(code, output, "missing.bin", "2 of 4 files failed")
        check("Sent and verified: first.bin" in output
              and "Sent and verified: last.bin" in output,
              f"the good files were not sent: {output.strip()}")
        expect_saved(server, folder, ["first.bin", "last.bin"])

    def too_large_file():
        # 50 MB is legal, but not after the encryption adds its padding
        files = {"huge.bin": bytes(50 * 1024 * 1024), "small.bin": b"small"}
        folder = make_client(root, "TooLarge", port, files)
        code, output = run_client(folder)
        expect_skipped(code, output, "huge.bin", "1 of 2 files failed")
        check("Sent and verified: small.bin" in output,
              "the file after it was not sent")

    def broken_me_info(lines, client_name, words="me.info"):
        def test():
            folder = make_client(root, client_name, port)
            with open(os.path.join(folder, "me.info"), "w") as file:
                file.write("\n".join(lines) + "\n")
            code, output = run_client(folder)
            expect_fatal(code, output, words)
        return test

    def missing_priv_key():
        folder = make_client(root, "NoPrivKey", port)
        code, output = run_client(folder)
        expect_success(code, output, ["data.bin"])
        os.remove(os.path.join(folder, "priv.key"))
        code, output = run_client(folder)
        expect_fatal(code, output, "priv.key")

    def broken_priv_key():
        folder = make_client(root, "BadPrivKey", port)
        code, output = run_client(folder)
        expect_success(code, output, ["data.bin"])
        with open(os.path.join(folder, "priv.key"), "w") as file:
            file.write("this is not base64!!\n")
        code, output = run_client(folder)
        expect_fatal(code, output, "base64")

    def someone_elses_priv_key():
        first = make_client(root, "KeyOwner", port)
        second = make_client(root, "KeyThief", port)
        for folder in (first, second):
            code, output = run_client(folder)
            expect_success(code, output, ["data.bin"])
        shutil.copy(os.path.join(first, "priv.key"),
                    os.path.join(second, "priv.key"))
        code, output = run_client(second)
        expect_fatal(code, output, "")

    def raw_attacks_do_not_stop_the_server():
        attacker = socket.create_connection(("127.0.0.1", port), timeout=5)
        attacker.sendall(struct.pack("<16sBHI", bytes(16), 3, 828,
                                     0xFFFFFFFF))
        answer = attacker.recv(7)
        check(len(answer) == 7 and struct.unpack("<BHI", answer)[1] == 1607,
              f"a 4 GB header was answered with {answer!r}")
        check(attacker.recv(1) == b"", "the connection was not closed")
        attacker.close()
        garbage = socket.create_connection(("127.0.0.1", port), timeout=5)
        for number in range(300):
            code = (825, 826, 827, 828, 900, 901, 902, 999)[number % 8]
            payload = os.urandom(number % 400)
            garbage.sendall(struct.pack("<16sBHI", os.urandom(16), 3, code,
                                        len(payload)) + payload)
        time.sleep(1)
        garbage.close()
        folder = make_client(root, "AfterAttack", port)
        code, output = run_client(folder)
        expect_success(code, output, ["data.bin"])

    run_test("01 register and send a binary and a text file",
             register_and_send)
    run_test("02 me.info and priv.key format", me_info_format)
    run_test("03 second run reconnects (827, 1605)", reconnect)
    run_test("04 a name that is taken (1601) ends with Fatal", name_taken)
    run_test("05 an empty file", empty_file)
    run_test("06 files at the 64 KB packet boundaries", packet_boundaries)
    run_test("07 a 5 MB file (80 packets)", big_file)
    run_test("08 files in a subfolder and by absolute path", paths)
    run_test("09 ten files in one run", many_files)
    run_test("10 three clients at the same time", three_clients_at_once)
    run_test("11 a client name of 100 characters", name_of_100_characters)
    run_test("12 a client name of 101 characters", name_of_101_characters)
    run_test("13 no transfer.json",
             bad_transfer("no file", "cannot open", "NoTransfer"))
    run_test("14 transfer.json that is not JSON",
             bad_transfer("{ this is not json", "", "NotJson"))
    run_test("15 transfer.json that is a list",
             bad_transfer("[1, 2, 3]", "JSON object", "AList"))
    run_test("16 no \"server\"",
             bad_transfer(good(server="remove"), "server", "NoServer"))
    run_test("17 no \"ip\"", bad_transfer(good(ip="remove"), "ip", "NoIp"))
    run_test("18 the port as text",
             bad_transfer(good(port=str(port)), "port", "PortText"))
    run_test("19 port 0", bad_transfer(good(port=0), "range", "Port0"))
    run_test("20 port 70000",
             bad_transfer(good(port=70000), "range", "Port70000"))
    run_test("21 no \"client\"",
             bad_transfer(good(client="remove"), "client", "NoClient"))
    run_test("22 an empty client name",
             bad_transfer(good(client=""), "", "EmptyName"))
    run_test("23 a client name that is not ASCII",
             bad_transfer(good(client="\u05d0\u05d5\u05e8\u05d9"), "ASCII",
                          "Hebrew"))
    run_test("24 no \"files\"",
             bad_transfer(good(files="remove"), "files", "NoFiles"))
    run_test("25 an empty files list",
             bad_transfer(good(files=[]), "empty", "EmptyList"))
    run_test("26 a number in the files list",
             bad_transfer(good(files=[5]), "not text", "NumberInList"))
    run_test("27 a file that doesn't exist", missing_file_in_list)
    run_test("28 a file name with a space",
             legal_file_name("my file.txt", "Space"))
    run_test("29 a file name that starts with a dot",
             illegal_file_name(".hidden", "Dot"))
    run_test("30 me.info with two lines",
             broken_me_info(["Ori", "00112233445566778899aabbccddeeff"],
                            "TwoLines"))
    run_test("31 me.info with an ID that is not hex",
             broken_me_info(["Ori", "z" * 32, "QUJD"], "NotHex", "hex"))
    run_test("32 me.info with an ID of a wrong length",
             broken_me_info(["Ori", "abc", "QUJD"], "ShortId"))
    run_test("33 priv.key is missing on reconnect", missing_priv_key)
    run_test("34 priv.key that is not Base64", broken_priv_key)
    run_test("35 priv.key of another client", someone_elses_priv_key)
    run_test("36 a file name with a comma",
             legal_file_name("report, final (2).pdf", "Comma"))
    run_test("37 bad files don't stop the other files",
             bad_files_do_not_stop_the_others)
    run_test("38 a file that is too large", too_large_file)
    run_test("39 a 4 GB header and 300 garbage requests don't stop the "
             "server", raw_attacks_do_not_stop_the_server)

    first_id = client_id_hex(shared["ori"]) if "ori" in shared else None
    server.stop()
    return first_id, shared


def restart_tests(root, first_id, shared):
    def reconnect_after_server_restart():
        check("ori" in shared, "test 01 failed, so there is no me.info")
        server = ServerProcess(root)
        folder = shared["ori"]
        with open(os.path.join(folder, "transfer.json")) as file:
            transfer = json.load(file)
        transfer["server"]["port"] = server.port
        with open(os.path.join(folder, "transfer.json"), "w") as file:
            json.dump(transfer, file)
        code, output = run_client(folder)
        server.stop()
        expect_success(code, output, ["data.bin", "notes.txt"])
        check("does not know Ori" in output,
              f"the client didn't get 1606: {output.strip()}")
        check("Registered as Ori" in output, "it didn't register again")
        check(client_id_hex(folder) != first_id, "the ID didn't change")

    def wrong_cksum_server():
        server = ServerProcess(root, wrong_cksum=True)
        folder = make_client(root, "WrongCksum", server.port)
        code, output = run_client(folder)
        log = server.output()
        server.stop()
        check(code == 1, f"exit code {code}: {output.strip()}")
        check(output.count("does not match, sending it again") == 3,
              f"expected 3 resends: {output.strip()}")
        check("Sent, but the cksums never matched: data.bin" in output,
              "no 'never matched' line")
        check(log.count("Wrong cksum, the file will be sent again") == 3,
              "the server didn't get three 901s")
        check("Wrong cksum for the fourth time" in log,
              "the server didn't get 902")

    def no_server():
        folder = make_client(root, "NoServer", new_port())
        code, output = run_client(folder)
        expect_fatal(code, output, "")

    def always_1607():
        fake = FakeServer(lambda code, payload: response(1607))
        folder = make_client(root, "Always1607", fake.port)
        code, output = run_client(folder)
        expect_fatal(code, output, "")
        printed = 0
        for line in output.splitlines():
            if line.strip() == "server responded with an error":
                printed += 1
        check(printed == 4, f"expected the message 4 times, got {printed}")
        check(fake.codes == [825, 825, 825, 825],
              f"expected 825 four times, got {fake.codes}")

    def huge_response():
        def handler(code, payload):
            return struct.pack("<BHI", 3, 1600, 0xFFFFFFFF)
        fake = FakeServer(handler)
        folder = make_client(root, "HugeAnswer", fake.port)
        start = time.time()
        code, output = run_client(folder)
        expect_fatal(code, output, "too large")
        check(time.time() - start < 20, "the client waited too long")

    def wrong_payload_size():
        fake = FakeServer(lambda code, payload: response(1600, b"short"))
        folder = make_client(root, "ShortId", fake.port)
        code, output = run_client(folder)
        expect_fatal(code, output, "expected response")

    def another_id_in_1602():
        def handler(code, payload):
            if code == 825:
                return response(1600, b"A" * 16)
            return response(1602, b"B" * 16 + bytes(128))
        fake = FakeServer(handler)
        folder = make_client(root, "OtherId", fake.port)
        code, output = run_client(folder)
        expect_fatal(code, output, "another client id")

    def server_closes_the_connection():
        fake = FakeServer(lambda code, payload: "close")
        folder = make_client(root, "Closed", fake.port)
        code, output = run_client(folder)
        expect_fatal(code, output, "")

    run_test("40 me.info exists but the server restarted (1606)",
             reconnect_after_server_restart)
    run_test("41 a server with a wrong cksum (901 x3, then 902)",
             wrong_cksum_server)
    run_test("42 no server is running", no_server)
    run_test("43 the server always answers 1607", always_1607)
    run_test("44 a response that announces 4 GB", huge_response)
    run_test("45 1600 with a wrong payload size", wrong_payload_size)
    run_test("46 1602 with another client's ID", another_id_in_1602)
    run_test("47 the server closes the connection",
             server_closes_the_connection)


def main():
    global CLIENT
    CLIENT = find_client_exe()
    if CLIENT is None or not os.path.isfile(CLIENT):
        print("The client .exe was not found. Set CLIENT_EXE at the top of "
              "this file, or pass its path as an argument.")
        return
    print(f"Client: {CLIENT}")
    print(f"Server: {os.path.join(SERVER_FOLDER, 'server.py')}")
    print()
    root = tempfile.mkdtemp(prefix="e2e_")
    try:
        first_id, shared = main_tests(root)
        restart_tests(root, first_id, shared)
    except Failed as err:
        print(f"Stopped: {err}")
    finally:
        shutil.rmtree(root, ignore_errors=True)
    passed = 0
    for _name, ok, _reason in results:
        if ok:
            passed += 1
    print()
    print(f"{passed} of {len(results)} passed")
    if passed == len(results):
        print("ALL END-TO-END TESTS OK")
    else:
        print("Failed:")
        for name, ok, reason in results:
            if not ok:
                print(f"  {name}: {reason}")


if __name__ == "__main__":
    main()
