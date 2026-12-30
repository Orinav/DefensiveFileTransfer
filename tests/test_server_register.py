import socket
import struct
import threading

from Crypto.Cipher import oaep
from Crypto.Hash import SHA1
from Crypto.PublicKey import RSA

from server import Server


def check(name, condition):
    if condition:
        print(f"{name}: PASSED")
    else:
        print(f"{name}: FAILED")


def start_server():
    # runs a server on a free port, in the background
    finder = socket.socket()
    finder.bind(("127.0.0.1", 0))
    port = finder.getsockname()[1]
    finder.close()
    server = Server(port)
    server.listen()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return port


def connect(port):
    return socket.create_connection(("127.0.0.1", port), timeout=5)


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


def ask(sock, client_id, code, payload):
    # sends one request and returns (code, payload) of the response
    sock.sendall(struct.pack("<16sBHI", client_id, 3, code, len(payload))
                 + payload)
    _version, answer_code, size = struct.unpack("<BHI",
                                                receive_exactly(sock, 7))
    return answer_code, receive_exactly(sock, size)


def register(sock, name):
    # returns the new client id (raises if the registration failed)
    code, payload = ask(sock, bytes(16), 825, name_field(name))
    if code != 1600:
        raise ValueError(f"registration of {name} failed with {code}")
    return payload


def make_client_keys():
    # like the C++ client: RSA 1024 bits, exponent 17 -> 160-byte public key
    private_key = RSA.generate(1024, e=17)
    return private_key, private_key.public_key().export_key(format="DER")


def open_aes_key(private_key, encrypted_key):
    return oaep.new(private_key, hashmod=SHA1).decrypt(encrypted_key)


# ---------- request 825 ----------

def test_register(port):
    sock = connect(port)
    code, payload = ask(sock, bytes(16), 825, name_field("Ori"))
    check("test_register", code == 1600 and len(payload) == 16)
    sock.close()


def test_register_the_same_name_again(port):
    sock = connect(port)
    register(sock, "Twice")
    code, payload = ask(sock, bytes(16), 825, name_field("Twice"))
    check("test_register_the_same_name_again",
          code == 1601 and payload == b"")
    sock.close()


def test_register_a_bad_name(port):
    sock = connect(port)
    code, payload = ask(sock, bytes(16), 825, b"A" * 255)
    check("test_register_a_bad_name", code == 1601 and payload == b"")
    sock.close()


def test_register_ignores_the_id_in_the_header(port):
    sock = connect(port)
    code, payload = ask(sock, b"\x55" * 16, 825, name_field("AnyId"))
    check("test_register_ignores_the_id_in_the_header",
          code == 1600 and payload != b"\x55" * 16)
    sock.close()


# ---------- request 826 ----------

def test_public_key(port):
    sock = connect(port)
    client_id = register(sock, "Dana")
    private_key, public_key = make_client_keys()
    code, payload = ask(sock, client_id, 826,
                        name_field("Dana") + public_key)
    aes_key = open_aes_key(private_key, payload[16:])
    check("test_public_key",
          code == 1602 and len(payload) == 16 + 128
          and payload[:16] == client_id and len(aes_key) == 32)
    sock.close()


def test_public_key_of_an_unknown_client(port):
    sock = connect(port)
    _private_key, public_key = make_client_keys()
    code, _payload = ask(sock, b"\x77" * 16, 826,
                         name_field("Nobody") + public_key)
    check("test_public_key_of_an_unknown_client", code == 1607)
    sock.close()


def test_public_key_with_a_wrong_name(port):
    sock = connect(port)
    client_id = register(sock, "Eli")
    _private_key, public_key = make_client_keys()
    code, _payload = ask(sock, client_id, 826,
                         name_field("NotEli") + public_key)
    check("test_public_key_with_a_wrong_name", code == 1607)
    sock.close()


def test_a_bad_public_key_is_not_kept(port):
    sock = connect(port)
    client_id = register(sock, "Gil")
    code, _payload = ask(sock, client_id, 826,
                         name_field("Gil") + b"\x01" * 160)
    reconnect_code, _payload = ask(sock, client_id, 827, name_field("Gil"))
    check("test_a_bad_public_key_is_not_kept",
          code == 1607 and reconnect_code == 1606)
    sock.close()


def test_a_public_key_cannot_be_replaced(port):
    # an attacker who knows the ID and the name sends his own key
    sock = connect(port)
    client_id = register(sock, "Victim")
    private_key, public_key = make_client_keys()
    ask(sock, client_id, 826, name_field("Victim") + public_key)
    _attacker_key, attacker_public_key = make_client_keys()
    attacker = connect(port)
    code, _payload = ask(attacker, client_id, 826,
                         name_field("Victim") + attacker_public_key)
    attacker.close()
    # the real client can still reconnect with its own key
    reconnect_code, payload = ask(sock, client_id, 827, name_field("Victim"))
    aes_key = open_aes_key(private_key, payload[16:])
    check("test_a_public_key_cannot_be_replaced",
          code == 1607 and reconnect_code == 1605 and len(aes_key) == 32)
    sock.close()


# ---------- request 827 ----------

def test_reconnect(port):
    sock = connect(port)
    client_id = register(sock, "Ron")
    private_key, public_key = make_client_keys()
    _code, first = ask(sock, client_id, 826, name_field("Ron") + public_key)
    sock.close()
    # a new connection, later
    sock = connect(port)
    code, payload = ask(sock, client_id, 827, name_field("Ron"))
    first_key = open_aes_key(private_key, first[16:])
    new_key = open_aes_key(private_key, payload[16:])
    check("test_reconnect",
          code == 1605 and payload[:16] == client_id
          and len(new_key) == 32 and new_key != first_key)
    sock.close()


def test_reconnect_of_an_unknown_client(port):
    sock = connect(port)
    code, payload = ask(sock, b"\x88" * 16, 827, name_field("Nobody"))
    check("test_reconnect_of_an_unknown_client",
          code == 1606 and payload == b"\x88" * 16)
    sock.close()


def test_reconnect_with_a_wrong_name(port):
    sock = connect(port)
    client_id = register(sock, "Tal")
    _private_key, public_key = make_client_keys()
    ask(sock, client_id, 826, name_field("Tal") + public_key)
    code, _payload = ask(sock, client_id, 827, name_field("NotTal"))
    check("test_reconnect_with_a_wrong_name", code == 1606)
    sock.close()


def test_reconnect_before_sending_a_public_key(port):
    sock = connect(port)
    client_id = register(sock, "Hila")
    code, _payload = ask(sock, client_id, 827, name_field("Hila"))
    check("test_reconnect_before_sending_a_public_key", code == 1606)
    sock.close()


def test_reconnect_with_a_bad_name_field(port):
    sock = connect(port)
    client_id = register(sock, "Noa")
    code, _payload = ask(sock, client_id, 827, b"A" * 255)
    check("test_reconnect_with_a_bad_name_field", code == 1606)
    sock.close()


def test_the_connection_stays_open_after_an_error(port):
    sock = connect(port)
    error_code, _payload = ask(sock, b"\x99" * 16, 826, b"short")
    code, payload = ask(sock, bytes(16), 825, name_field("AfterError"))
    check("test_the_connection_stays_open_after_an_error",
          error_code == 1607 and code == 1600 and len(payload) == 16)
    sock.close()


def run(test_function, port):
    # a test that crashes is reported as FAILED, with the reason
    try:
        test_function(port)
    except Exception as err:
        print(f"{test_function.__name__}: FAILED, it crashed with "
              f"{type(err).__name__}: {err}")


if __name__ == "__main__":
    server_port = start_server()
    run(test_register, server_port)
    run(test_register_the_same_name_again, server_port)
    run(test_register_a_bad_name, server_port)
    run(test_register_ignores_the_id_in_the_header, server_port)
    run(test_public_key, server_port)
    run(test_public_key_of_an_unknown_client, server_port)
    run(test_public_key_with_a_wrong_name, server_port)
    run(test_a_bad_public_key_is_not_kept, server_port)
    run(test_a_public_key_cannot_be_replaced, server_port)
    run(test_reconnect, server_port)
    run(test_reconnect_of_an_unknown_client, server_port)
    run(test_reconnect_with_a_wrong_name, server_port)
    run(test_reconnect_before_sending_a_public_key, server_port)
    run(test_reconnect_with_a_bad_name_field, server_port)
    run(test_the_connection_stays_open_after_an_error, server_port)
