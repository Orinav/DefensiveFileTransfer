import socket
import struct
import threading
import time

from server import Server

UNKNOWN_CODE = 999  # no such request: the server must answer 1607


def check(name, condition):
    if condition:
        print(f"{name}: PASSED")
    else:
        print(f"{name}: FAILED")


def start_server(idle_timeout=300):
    # runs a server on a free port, in the background
    finder = socket.socket()
    finder.bind(("127.0.0.1", 0))
    port = finder.getsockname()[1]
    finder.close()
    server = Server(port, idle_timeout=idle_timeout)
    server.listen()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def connect(port):
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    return sock


def make_request(code, payload, size=None):
    if size is None:
        size = len(payload)
    return struct.pack("<16sBHI", b"\xaa" * 16, 3, code, size) + payload


def receive_exactly(sock, size):
    data = b""
    while len(data) < size:
        piece = sock.recv(size - len(data))
        if not piece:
            break
        data += piece
    return data


def is_error_response(data):
    return data == struct.pack("<BHI", 3, 1607, 0)


def test_unknown_code_gets_an_error(port):
    sock = connect(port)
    sock.sendall(make_request(UNKNOWN_CODE, b""))
    check("test_unknown_code_gets_an_error",
          is_error_response(receive_exactly(sock, 7)))
    sock.close()


def test_a_request_in_small_pieces(port):
    # the pauses make sure that the pieces arrive in separate reads
    request = make_request(UNKNOWN_CODE, b"N" * 255)
    boundaries = [0, 10, 23, 100, len(request)]
    sock = connect(port)
    for index in range(len(boundaries) - 1):
        sock.sendall(request[boundaries[index]:boundaries[index + 1]])
        time.sleep(0.2)
    first_answer = receive_exactly(sock, 7)
    # the connection is still fine: one more request gets an answer
    sock.sendall(make_request(UNKNOWN_CODE, b""))
    second_answer = receive_exactly(sock, 7)
    check("test_a_request_in_small_pieces",
          is_error_response(first_answer) and is_error_response(second_answer))
    sock.close()


def test_two_requests_together(port):
    sock = connect(port)
    sock.sendall(make_request(UNKNOWN_CODE, b"x" * 10)
                 + make_request(UNKNOWN_CODE, b""))
    answers = receive_exactly(sock, 14)
    check("test_two_requests_together",
          is_error_response(answers[:7]) and is_error_response(answers[7:]))
    sock.close()


def test_a_huge_size_closes_the_connection(port):
    sock = connect(port)
    sock.sendall(make_request(UNKNOWN_CODE, b"", size=0xFFFFFFFF))
    answer = receive_exactly(sock, 7)
    after = sock.recv(10)
    check("test_a_huge_size_closes_the_connection",
          is_error_response(answer) and after == b"")
    sock.close()


def test_ten_clients_at_once(port):
    sockets = []
    for _ in range(10):
        sockets.append(connect(port))
    for sock in sockets:
        sock.sendall(make_request(UNKNOWN_CODE, b""))
    all_answered = True
    for sock in sockets:
        if not is_error_response(receive_exactly(sock, 7)):
            all_answered = False
        sock.close()
    check("test_ten_clients_at_once", all_answered)


def test_a_client_that_disappears(port):
    # half a header, and the client is gone: the server must go on
    sock = connect(port)
    sock.sendall(make_request(UNKNOWN_CODE, b"")[:10])
    sock.close()
    other = connect(port)
    other.sendall(make_request(UNKNOWN_CODE, b""))
    check("test_a_client_that_disappears",
          is_error_response(receive_exactly(other, 7)))
    other.close()


def test_a_client_that_closes_without_reading(port):
    # the answer is never read, so closing resets the connection
    sock = connect(port)
    sock.sendall(make_request(UNKNOWN_CODE, b""))
    time.sleep(0.2)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                    struct.pack("ii", 1, 0))
    sock.close()
    time.sleep(0.2)
    other = connect(port)
    other.sendall(make_request(UNKNOWN_CODE, b""))
    check("test_a_client_that_closes_without_reading",
          is_error_response(receive_exactly(other, 7)))
    other.close()


def test_a_client_that_never_reads(port):
    # many requests and no reading: the server must not get stuck or crash
    sock = connect(port)
    try:
        sock.sendall(make_request(UNKNOWN_CODE, b"") * 300000)
    except OSError:
        pass
    sock.close()
    other = connect(port)
    other.sendall(make_request(UNKNOWN_CODE, b""))
    check("test_a_client_that_never_reads",
          is_error_response(receive_exactly(other, 7)))
    other.close()


def test_a_big_request_is_answered_quickly(port):
    # 8 MB arrive in thousands of small reads; the buffer must not be copied
    # again for every read (that took seconds and grew with the size squared)
    payload = b"x" * (8 * 1024 * 1024)
    sock = connect(port)
    start = time.time()
    sock.sendall(make_request(UNKNOWN_CODE, payload))
    answer = receive_exactly(sock, 7)
    seconds = time.time() - start
    check("test_a_big_request_is_answered_quickly",
          is_error_response(answer) and seconds < 1.5)
    sock.close()


def test_an_idle_client_is_disconnected(_unused):
    # a server that waits only 2 seconds: a silent client is closed, while
    # a client that keeps sending stays connected
    server = start_server(idle_timeout=2)
    silent = connect(server.port)
    active = connect(server.port)
    for _ in range(8):
        time.sleep(0.5)
        active.sendall(make_request(UNKNOWN_CODE, b""))
        receive_exactly(active, 7)
    silent_closed = silent.recv(10) == b""
    active.sendall(make_request(UNKNOWN_CODE, b""))
    active_open = is_error_response(receive_exactly(active, 7))
    check("test_an_idle_client_is_disconnected",
          silent_closed and active_open)
    silent.close()
    active.close()


def test_no_connection_is_left_open(server):
    # every client of the tests above has left: the server must close them all
    time.sleep(0.5)
    check("test_no_connection_is_left_open",
          len(server.buffers) == 0 and len(server.connection_clients) == 0
          and len(server.last_activity) == 0)


def run(test_function, argument):
    # a test that crashes is reported as FAILED, with the reason
    try:
        test_function(argument)
    except Exception as err:
        print(f"{test_function.__name__}: FAILED, it crashed with "
              f"{type(err).__name__}: {err}")


if __name__ == "__main__":
    test_server = start_server()
    server_port = test_server.port
    run(test_unknown_code_gets_an_error, server_port)
    run(test_a_request_in_small_pieces, server_port)
    run(test_two_requests_together, server_port)
    run(test_a_huge_size_closes_the_connection, server_port)
    run(test_ten_clients_at_once, server_port)
    run(test_a_client_that_disappears, server_port)
    run(test_a_client_that_closes_without_reading, server_port)
    run(test_a_client_that_never_reads, server_port)
    run(test_a_big_request_is_answered_quickly, server_port)
    run(test_an_idle_client_is_disconnected, None)
    run(test_no_connection_is_left_open, test_server)
