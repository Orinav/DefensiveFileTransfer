import os
import socket
import struct
import tempfile
import threading
import time

from Crypto.Cipher import AES, oaep
from Crypto.Hash import SHA1
from Crypto.PublicKey import RSA
from Crypto.Util.Padding import pad

from cksum import memcrc
from server import Server

PACKET_SIZE = 64 * 1024


def check(name, condition):
    if condition:
        print(f"{name}: PASSED")
    else:
        print(f"{name}: FAILED")


def start_server(folder):
    # runs a server on a free port, in the background, saving into folder
    finder = socket.socket()
    finder.bind(("127.0.0.1", 0))
    port = finder.getsockname()[1]
    finder.close()
    server = Server(port, folder)
    server.listen()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def name_field(text):
    return text.encode("ascii").ljust(255, b"\x00")


def receive_exactly(sock, size):
    data = b""
    while len(data) < size:
        piece = sock.recv(size - len(data))
        if not piece:
            break
        data += piece
    return data


def send_request(sock, client_id, code, payload):
    sock.sendall(struct.pack("<16sBHI", client_id, 3, code, len(payload))
                 + payload)


def receive_response(sock):
    _version, code, size = struct.unpack("<BHI", receive_exactly(sock, 7))
    return code, receive_exactly(sock, size)


def ask(sock, client_id, code, payload):
    send_request(sock, client_id, code, payload)
    return receive_response(sock)


class TestClient:
    # does what the C++ client does: register, keys, encrypted packets

    def __init__(self, port, name):
        self.name = name
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        code, self.client_id = ask(self.sock, bytes(16), 825,
                                   name_field(name))
        if code != 1600:
            raise ValueError(f"registration failed: {code}")
        self.private_key = RSA.generate(1024, e=17)
        public_key = self.private_key.public_key().export_key(format="DER")
        code, payload = ask(self.sock, self.client_id, 826,
                            name_field(name) + public_key)
        if code != 1602:
            raise ValueError(f"public key failed: {code}")
        self.aes_key = self.open_key(payload[16:])

    def open_key(self, encrypted_key):
        return oaep.new(self.private_key, hashmod=SHA1).decrypt(encrypted_key)

    def packets(self, file_name, data, aes_key=None, original_size=None):
        # the payloads of request 828 for this file
        if aes_key is None:
            aes_key = self.aes_key
        if original_size is None:
            original_size = len(data)
        cipher = AES.new(aes_key, AES.MODE_CBC, iv=bytes(16))
        encrypted = cipher.encrypt(pad(data, 16))
        pieces = []
        for start in range(0, len(encrypted), PACKET_SIZE):
            pieces.append(encrypted[start:start + PACKET_SIZE])
        payloads = []
        for number in range(1, len(pieces) + 1):
            fixed = struct.pack("<IIHH255s", len(encrypted), original_size,
                                number, len(pieces), name_field(file_name))
            payloads.append(fixed + pieces[number - 1])
        return payloads

    def send_file(self, file_name, data, aes_key=None):
        # sends all the packets and returns the response (code, payload)
        for payload in self.packets(file_name, data, aes_key):
            send_request(self.sock, self.client_id, 828, payload)
        return receive_response(self.sock)

    def close(self):
        self.sock.close()


def crc_answer_is_right(client, payload, file_name, data):
    client_id, content_size, field, crc = struct.unpack("<16sI255sI",
                                                        payload)
    encrypted_size = (len(data) // 16 + 1) * 16
    return (client_id == client.client_id and content_size == encrypted_size
            and field == name_field(file_name) and crc == memcrc(data))


def pending_file(server, client, file_name):
    # a file that waits for request 900
    registered = server.registry.find_by_id(client.client_id)
    received = registered.pending_files[file_name]
    with open(received.path, "rb") as file:
        return received, file.read()


def saved_file(server, client, file_name):
    # a file that was verified
    received = server.registry.find_by_id(client.client_id).files[file_name]
    with open(received.path, "rb") as file:
        return received, file.read()


def verify(client, file_name):
    code, _payload = ask(client.sock, client.client_id, 900,
                         name_field(file_name))
    return code


def test_a_file_in_one_packet(server):
    client = TestClient(server.port, "One")
    data = b"hello, server" * 100
    code, payload = client.send_file("one.txt", data)
    received, content = pending_file(server, client, "one.txt")
    check("test_a_file_in_one_packet",
          code == 1603 and crc_answer_is_right(client, payload, "one.txt",
                                               data)
          and content == data and received.verified is False)
    client.close()


def test_a_file_in_many_packets(server):
    client = TestClient(server.port, "Many")
    data = bytes(range(256)) * 1200
    code, payload = client.send_file("many.bin", data)
    _received, content = pending_file(server, client, "many.bin")
    check("test_a_file_in_many_packets",
          code == 1603 and crc_answer_is_right(client, payload, "many.bin",
                                               data)
          and content == data)
    client.close()


def test_no_answer_before_the_last_packet(server):
    client = TestClient(server.port, "Waiting")
    payloads = client.packets("wait.bin", bytes(100000))
    send_request(client.sock, client.client_id, 828, payloads[0])
    client.sock.settimeout(0.5)
    try:
        early = client.sock.recv(7)
    except TimeoutError:
        early = b""
    client.sock.settimeout(5)
    send_request(client.sock, client.client_id, 828, payloads[1])
    code, _payload = receive_response(client.sock)
    check("test_no_answer_before_the_last_packet", early == b""
          and code == 1603)
    client.close()


def test_crc_ok(server):
    client = TestClient(server.port, "Verified")
    client.send_file("good.bin", b"good" * 50)
    code, payload = ask(client.sock, client.client_id, 900,
                        name_field("good.bin"))
    received, _content = saved_file(server, client, "good.bin")
    check("test_crc_ok", code == 1604 and payload == client.client_id
          and received.verified is True)
    client.close()


def test_crc_retry_and_send_again(server):
    client = TestClient(server.port, "Retry")
    client.send_file("again.bin", b"first" * 50)
    send_request(client.sock, client.client_id, 901, name_field("again.bin"))
    code, _payload = client.send_file("again.bin", b"second" * 50)
    _received, content = pending_file(server, client, "again.bin")
    ok_code, _payload = ask(client.sock, client.client_id, 900,
                            name_field("again.bin"))
    check("test_crc_retry_and_send_again",
          code == 1603 and content == b"second" * 50 and ok_code == 1604)
    client.close()


def test_crc_abort(server):
    client = TestClient(server.port, "Abort")
    client.send_file("bad.bin", b"bad" * 50)
    code, payload = ask(client.sock, client.client_id, 902,
                        name_field("bad.bin"))
    registered = server.registry.find_by_id(client.client_id)
    check("test_crc_abort", code == 1604 and payload == client.client_id
          and registered.files == {} and registered.pending_files == {})
    client.close()


def test_crc_for_a_file_never_sent(server):
    client = TestClient(server.port, "NoFile")
    code, _payload = ask(client.sock, client.client_id, 900,
                         name_field("never.bin"))
    check("test_crc_for_a_file_never_sent", code == 1607)
    client.close()


def test_a_file_from_an_unknown_client(server):
    sock = socket.create_connection(("127.0.0.1", server.port), timeout=5)
    payload = struct.pack("<IIHH255s", 16, 1, 1, 1, name_field("x.bin"))
    code, _payload = ask(sock, b"\x42" * 16, 828, payload + bytes(16))
    check("test_a_file_from_an_unknown_client", code == 1607)
    sock.close()


def test_a_file_before_the_public_key(server):
    sock = socket.create_connection(("127.0.0.1", server.port), timeout=5)
    _code, client_id = ask(sock, bytes(16), 825, name_field("NoKeyYet"))
    payload = struct.pack("<IIHH255s", 16, 1, 1, 1, name_field("x.bin"))
    code, _payload = ask(sock, client_id, 828, payload + bytes(16))
    check("test_a_file_before_the_public_key", code == 1607)
    sock.close()


def test_packets_out_of_order(server):
    client = TestClient(server.port, "Order")
    payloads = client.packets("order.bin", bytes(200000))
    send_request(client.sock, client.client_id, 828, payloads[0])
    code, _payload = ask(client.sock, client.client_id, 828, payloads[2])
    # the file was dropped: packet 2 does not fit any more
    late_code, _payload = ask(client.sock, client.client_id, 828,
                              payloads[1])
    # starting again from packet 1 works
    final_code, _payload = client.send_file("order.bin", bytes(200000))
    check("test_packets_out_of_order",
          code == 1607 and late_code == 1607 and final_code == 1603)
    client.close()


def test_a_packet_of_another_file(server):
    client = TestClient(server.port, "Mixed")
    first = client.packets("first.bin", bytes(100000))
    second = client.packets("second.bin", bytes(100000))
    send_request(client.sock, client.client_id, 828, first[0])
    code, _payload = ask(client.sock, client.client_id, 828, second[1])
    check("test_a_packet_of_another_file", code == 1607)
    client.close()


def test_path_traversal_is_refused(server):
    client = TestClient(server.port, "Traversal")
    name = "..\\..\\evil.txt"
    payload = struct.pack("<IIHH255s", 16, 1, 1, 1, name_field(name))
    code, _payload = ask(client.sock, client.client_id, 828,
                         payload + bytes(16))
    outside = os.path.join(os.path.dirname(server.files_folder), "evil.txt")
    check("test_path_traversal_is_refused",
          code == 1607 and not os.path.exists(outside))
    client.close()


def test_a_file_encrypted_with_a_wrong_key(server):
    # usually the padding is wrong (1607); rarely it looks right by chance,
    # and then the cksum shows that the file is not the original one
    client = TestClient(server.port, "WrongKey")
    data = b"secret" * 100
    code, payload = client.send_file("wrong.bin", data, aes_key=bytes(32))
    if code == 1603:
        result = not crc_answer_is_right(client, payload, "wrong.bin", data)
    else:
        result = code == 1607
    check("test_a_file_encrypted_with_a_wrong_key", result)
    client.close()


def test_a_wrong_original_size(server):
    # the client says the file had 5 more bytes than it really had
    client = TestClient(server.port, "WrongSize")
    data = b"size" * 100
    payloads = client.packets("size.bin", data, original_size=len(data) + 5)
    code, _payload = ask(client.sock, client.client_id, 828, payloads[0])
    registered = server.registry.find_by_id(client.client_id)
    check("test_a_wrong_original_size",
          code == 1607 and "size.bin" not in registered.pending_files)
    client.close()


def test_the_packets_are_dropped_after_the_file(server):
    # after the last packet the pieces are not kept in memory
    client = TestClient(server.port, "Dropped")
    code, _payload = client.send_file("done.bin", bytes(100000))
    registered = server.registry.find_by_id(client.client_id)
    check("test_the_packets_are_dropped_after_the_file",
          code == 1603 and registered.incoming_file is None)
    client.close()


def test_leaving_in_the_middle_drops_the_file(server):
    client = TestClient(server.port, "Leaving")
    payloads = client.packets("half.bin", bytes(100000))
    send_request(client.sock, client.client_id, 828, payloads[0])
    time.sleep(0.3)
    registered = server.registry.find_by_id(client.client_id)
    started = registered.incoming_file is not None
    client.close()
    time.sleep(0.3)
    check("test_leaving_in_the_middle_drops_the_file",
          started and registered.incoming_file is None)


def test_the_old_version_stays_until_900(server):
    client = TestClient(server.port, "Versions")
    client.send_file("doc.txt", b"old" * 50)
    verify(client, "doc.txt")
    client.send_file("doc.txt", b"new" * 50)
    _received, before = saved_file(server, client, "doc.txt")
    code = verify(client, "doc.txt")
    received, after = saved_file(server, client, "doc.txt")
    check("test_the_old_version_stays_until_900",
          before == b"old" * 50 and code == 1604 and after == b"new" * 50
          and not os.path.exists(os.path.join(
              os.path.dirname(received.path), ".pending", "doc.txt")))
    client.close()


def test_the_old_version_stays_after_902(server):
    client = TestClient(server.port, "Aborted")
    client.send_file("doc.txt", b"old" * 50)
    verify(client, "doc.txt")
    client.send_file("doc.txt", b"damaged" * 50)
    path = pending_file(server, client, "doc.txt")[0].path
    ask(client.sock, client.client_id, 902, name_field("doc.txt"))
    received, content = saved_file(server, client, "doc.txt")
    check("test_the_old_version_stays_after_902",
          content == b"old" * 50 and received.verified is True
          and not os.path.exists(path))
    client.close()


def test_the_old_version_stays_after_leaving(server):
    # the client leaves after the file arrived, but before request 900
    client = TestClient(server.port, "LeftEarly")
    client.send_file("doc.txt", b"old" * 50)
    verify(client, "doc.txt")
    client.send_file("doc.txt", b"new" * 50)
    path = pending_file(server, client, "doc.txt")[0].path
    client.close()
    time.sleep(0.3)
    _received, content = saved_file(server, client, "doc.txt")
    check("test_the_old_version_stays_after_leaving",
          content == b"old" * 50 and not os.path.exists(path))


def test_an_old_connection_does_not_drop_a_new_file(server):
    # the client reconnected, and only then its first connection closes
    client = TestClient(server.port, "TwoSockets")
    client.send_file("first.bin", b"first" * 50)
    verify(client, "first.bin")
    old_sock = client.sock
    client.sock = socket.create_connection(("127.0.0.1", server.port),
                                           timeout=5)
    client.send_file("second.bin", b"second" * 50)
    old_sock.close()
    time.sleep(0.3)
    check("test_an_old_connection_does_not_drop_a_new_file",
          verify(client, "second.bin") == 1604)
    client.close()


def test_900_twice(server):
    client = TestClient(server.port, "Twice")
    client.send_file("twice.bin", b"twice" * 50)
    codes = [verify(client, "twice.bin"), verify(client, "twice.bin")]
    _received, content = saved_file(server, client, "twice.bin")
    check("test_900_twice",
          codes == [1604, 1607] and content == b"twice" * 50)
    client.close()


def test_a_name_with_spaces_and_a_comma(server):
    client = TestClient(server.port, "Comma")
    name = "report, final (2).pdf"
    code, _payload = client.send_file(name, b"text" * 50)
    ok_code = verify(client, name)
    _received, content = saved_file(server, client, name)
    check("test_a_name_with_spaces_and_a_comma",
          code == 1603 and ok_code == 1604 and content == b"text" * 50)
    client.close()


def test_two_clients_with_the_same_file_name(server):
    first = TestClient(server.port, "SameNameA")
    second = TestClient(server.port, "SameNameB")
    first.send_file("same.txt", b"from A" * 10)
    second.send_file("same.txt", b"from B" * 10)
    verify(first, "same.txt")
    verify(second, "same.txt")
    first_file, first_content = saved_file(server, first, "same.txt")
    second_file, second_content = saved_file(server, second, "same.txt")
    check("test_two_clients_with_the_same_file_name",
          first_content == b"from A" * 10 and second_content == b"from B" * 10
          and first_file.path != second_file.path)
    first.close()
    second.close()


def test_reconnect_and_send_a_file(server):
    client = TestClient(server.port, "Back")
    client.sock.close()
    client.sock = socket.create_connection(("127.0.0.1", server.port),
                                           timeout=5)
    code, payload = ask(client.sock, client.client_id, 827,
                        name_field("Back"))
    client.aes_key = client.open_key(payload[16:])
    file_code, _payload = client.send_file("back.bin", b"back" * 100)
    check("test_reconnect_and_send_a_file", code == 1605
          and file_code == 1603)
    client.close()


def test_files_stay_inside_the_folder(server):
    inside = True
    for client_id in server.registry.clients:
        client = server.registry.clients[client_id]
        for file_name in client.files:
            path = os.path.abspath(client.files[file_name].path)
            if not path.startswith(os.path.abspath(server.files_folder)):
                inside = False
    check("test_files_stay_inside_the_folder", inside)


def run(test_function, server):
    # a test that crashes is reported as FAILED, with the reason
    try:
        test_function(server)
    except Exception as err:
        print(f"{test_function.__name__}: FAILED, it crashed with "
              f"{type(err).__name__}: {err}")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temporary_folder:
        test_server = start_server(os.path.join(temporary_folder, "files"))
        run(test_a_file_in_one_packet, test_server)
        run(test_a_file_in_many_packets, test_server)
        run(test_no_answer_before_the_last_packet, test_server)
        run(test_crc_ok, test_server)
        run(test_crc_retry_and_send_again, test_server)
        run(test_crc_abort, test_server)
        run(test_crc_for_a_file_never_sent, test_server)
        run(test_a_file_from_an_unknown_client, test_server)
        run(test_a_file_before_the_public_key, test_server)
        run(test_packets_out_of_order, test_server)
        run(test_a_packet_of_another_file, test_server)
        run(test_path_traversal_is_refused, test_server)
        run(test_a_file_encrypted_with_a_wrong_key, test_server)
        run(test_a_wrong_original_size, test_server)
        run(test_the_packets_are_dropped_after_the_file, test_server)
        run(test_leaving_in_the_middle_drops_the_file, test_server)
        run(test_the_old_version_stays_until_900, test_server)
        run(test_the_old_version_stays_after_902, test_server)
        run(test_the_old_version_stays_after_leaving, test_server)
        run(test_an_old_connection_does_not_drop_a_new_file, test_server)
        run(test_900_twice, test_server)
        run(test_a_name_with_spaces_and_a_comma, test_server)
        run(test_two_clients_with_the_same_file_name, test_server)
        run(test_reconnect_and_send_a_file, test_server)
        run(test_files_stay_inside_the_folder, test_server)
