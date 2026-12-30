import os
import selectors
import socket
import time
import uuid

from cksum import memcrc
from clients import ClientRegistry
from config import read_port
from crypto import decrypt_file, encrypt_with_public_key, generate_aes_key
from protocol import (
    REQUEST_CRC_ABORT,
    REQUEST_CRC_OK,
    REQUEST_CRC_RETRY,
    REQUEST_RECONNECT,
    REQUEST_REGISTER,
    REQUEST_SEND_FILE,
    REQUEST_SEND_PUBLIC_KEY,
    RESPONSE_ACKNOWLEDGE,
    RESPONSE_FILE_CRC,
    RESPONSE_GENERAL_ERROR,
    RESPONSE_PUBLIC_KEY_OK,
    RESPONSE_RECONNECT_OK,
    RESPONSE_RECONNECT_REJECTED,
    RESPONSE_REGISTER_FAILED,
    RESPONSE_REGISTER_OK,
    build_file_crc_payload,
    build_response,
    extract_request,
    parse_file_name,
    parse_file_request,
    parse_name,
    parse_public_key_request,
)

RECEIVE_SIZE = 1024
FILES_FOLDER = "received_files"  # The folder that will store all the files.
# Files that wait for request 900. No client file can have this name,
# because a file name can't start with a dot.
PENDING_FOLDER = ".pending"
IDLE_TIMEOUT_SECONDS = 5 * 60
CHECK_INTERVAL_SECONDS = 1


class Server:
    """The server, handles many clients at once with a selector."""

    def __init__(self, port, files_folder=FILES_FOLDER,
                 idle_timeout=IDLE_TIMEOUT_SECONDS):
        self.port = port
        self.files_folder = files_folder
        self.idle_timeout = idle_timeout
        self.selector = selectors.DefaultSelector()
        self.buffers = {}
        self.last_activity = {}
        self.connection_clients = {}
        self.registry = ClientRegistry()

    def listen(self):
        """Opens the listening socket."""
        listening_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listening_socket.bind(("", self.port))
        listening_socket.listen()
        listening_socket.setblocking(False)
        self.selector.register(listening_socket, selectors.EVENT_READ,
                               self.accept)

    def serve_forever(self):
        """The main loop - waits for events and calls the method that
        was registered for each socket. select returns at least once a second,
        so idle connections can be closed even when nothing happens.
        """
        while True:
            events = self.selector.select(timeout=CHECK_INTERVAL_SECONDS)
            for key, mask in events:
                callback = key.data
                callback(key.fileobj, mask)
            self.close_idle_connections()

    def close_idle_connections(self):
        """Closes the connections that didn't send anything
        for idle_timeout seconds
        """
        now = time.monotonic()
        idle = []
        for conn in self.last_activity:
            if now - self.last_activity[conn] > self.idle_timeout:
                idle.append(conn)
        for conn in idle:
            print("Closing a connection that was idle for too long")
            self.close(conn)

    def accept(self, listening_socket, mask):
        """A new client connected -
        he gets an empty buffer and his socket watched.
        """
        conn, address = listening_socket.accept()
        print(f"A client connected from {address}")
        conn.setblocking(False)
        self.buffers[conn] = bytearray()
        self.last_activity[conn] = time.monotonic()
        self.selector.register(conn, selectors.EVENT_READ, self.read)

    def read(self, conn, mask):
        """Adds arriving data to the client's buffer and handles
        every complete request in it one by one.
        A request that hasn't fully arrived stays in the buffer
        until the rest of it comes.
        """
        try:
            data = conn.recv(RECEIVE_SIZE)
        except OSError:
            data = b""
        if not data:
            self.close(conn)
            return
        self.last_activity[conn] = time.monotonic()
        buffer = self.buffers[conn]
        buffer += data
        while True:
            try:
                request, buffer = extract_request(buffer)
            except ValueError as err:
                print(f"A bad request header: {err}")
                self.send(conn, build_response(RESPONSE_GENERAL_ERROR, b""))
                self.close(conn)
                return
            if request is None:
                break
            response = self.handle_request(conn, request)
            if response is not None and not self.send(conn, response):
                self.close(conn)
                return
        self.buffers[conn] = buffer

    def send(self, conn, response):
        """Sends the whole response.
        Returns False if there's no connection.
        """
        try:
            conn.sendall(response)
        except OSError:
            return False
        return True

    def close(self, conn):
        """Stops watching a connection and closes it.
        If this was the client's last connection, then files that were still
        arriving or weren't verified are dropped.
        """
        if conn in self.connection_clients:
            client = self.connection_clients.pop(conn)
            if client not in self.connection_clients.values():
                self.drop_unfinished_files(client)
        self.selector.unregister(conn)
        del self.buffers[conn]
        del self.last_activity[conn]
        conn.close()

    def drop_unfinished_files(self, client):
        """Drops the file that was still arriving
        and the files that were never verified.
        """
        if client.incoming_file is not None:
            print("Dropped an unfinished file: "
                  f"{client.incoming_file.file_name}")
        client.cancel_file()
        for file_name in list(client.pending_files):
            print(f"Dropped a file that wasn't verified: {file_name}")
            self.drop_pending_file(client, file_name)

    def drop_pending_file(self, client, file_name):
        """Forgets a file that wasn't verified and deletes it from the disk."""
        pending = client.pending_files.pop(file_name)
        try:
            os.remove(pending.path)
        except OSError as err:
            print(f"Cannot delete {file_name}: {err}")

    def handle_request(self, conn, request):
        """Passes the request to the method that handles its code
        and returns the answer or None when nothing should be sent back.
        Wrong input and file errors are answered with 1607.
        """
        client_id, _version, code, payload = request
        payload = bytes(payload)
        handlers = {
            REQUEST_REGISTER: self.handle_register,
            REQUEST_SEND_PUBLIC_KEY: self.handle_public_key,
            REQUEST_RECONNECT: self.handle_reconnect,
            REQUEST_SEND_FILE: self.handle_file_packet,
            REQUEST_CRC_OK: self.handle_crc_ok,
            REQUEST_CRC_RETRY: self.handle_crc_retry,
            REQUEST_CRC_ABORT: self.handle_crc_abort,
        }
        if code not in handlers:
            print(f"Request {code}: unknown request code")
            return build_response(RESPONSE_GENERAL_ERROR, b"")
        try:
            return handlers[code](conn, client_id, payload)
        except ValueError as err:
            print(f"Request {code} refused: {err}")
        except OSError as err:
            print(f"Request {code}: a file error: {err}")
        return build_response(RESPONSE_GENERAL_ERROR, b"")

    def find_client(self, client_id, name):
        """Finds the client by its ID and checks that the name matches.
        Raises ValueError if there's no such client.
        """
        client = self.registry.find_by_id(client_id)
        if client is None or client.name != name:
            raise ValueError("Unknown client, or a name that does not match")
        return client

    def handle_register(self, conn, client_id, payload):
        """Request 825 - registers a new name.
        Answers 1600 with the new ID or 1601 if the name isn't valid
        or is already taken.
        """
        try:
            name = parse_name(payload)
            client = self.registry.register(name)
        except ValueError as err:
            print(f"Registration refused: {err}")
            return build_response(RESPONSE_REGISTER_FAILED, b"")
        print(f"Registered: {name}")
        return build_response(RESPONSE_REGISTER_OK, client.client_id)

    def handle_public_key(self, conn, client_id, payload):
        """Request 826 - saves the client's public key, makes a new AES key
        and sends it back encrypted with that public key (1602).
        Raises ValueError if the client already has a public key,
        so nobody can replace it with his own key.
        """
        name, public_key = parse_public_key_request(payload)
        client = self.find_client(client_id, name)
        if client.public_key is not None:
            raise ValueError("This client already has a public key")
        aes_key = generate_aes_key()
        encrypted_key = encrypt_with_public_key(public_key, aes_key)
        client.public_key = public_key
        client.aes_key = aes_key
        client.cancel_file()
        print(f"Public key received: {name}")
        return build_response(RESPONSE_PUBLIC_KEY_OK,
                              client_id + encrypted_key)

    def handle_reconnect(self, conn, client_id, payload):
        """Request 827 - a client we already know gets a new AES key (1605).
        Answers 1606 if we don't know the client or don't have its public key.
        """
        try:
            name = parse_name(payload)
        except ValueError:
            name = None
        client = self.registry.find_by_id(client_id)
        if client is None or client.name != name or client.public_key is None:
            print("Reconnection refused")
            return build_response(RESPONSE_RECONNECT_REJECTED, client_id)
        client.aes_key = generate_aes_key()
        encrypted_key = encrypt_with_public_key(client.public_key,
                                                client.aes_key)
        client.cancel_file()
        print(f"Reconnected: {name}")
        return build_response(RESPONSE_RECONNECT_OK,
                              client_id + encrypted_key)

    def handle_file_packet(self, conn, client_id, payload):
        """Request 828 - one packet of an encrypted file.
        Nothing is sent back until the last packet.
        Then the file is decrypted and saved, and 1603 is sent with its cksum.
        Raises ValueError if the packet isn't valid
        or doesn't belong to the file
        or if the file can't be decrypted.
        Raises OSError if the file can't be saved.
        """
        (content_size, original_size, packet_number, total_packets,
         file_name, name_field, piece) = parse_file_request(payload)
        client = self.registry.find_by_id(client_id)
        if client is None or client.aes_key is None:
            raise ValueError("Unknown client, or no AES key yet")
        self.connection_clients[conn] = client
        if packet_number == 1:
            client.start_file(file_name, name_field, content_size,
                              original_size, total_packets)
        incoming = client.incoming_file
        if incoming is None or not incoming.same_file_as(
                file_name, content_size, original_size, total_packets):
            client.cancel_file()
            raise ValueError("The packet does not belong to the file")
        try:
            incoming.add_packet(packet_number, piece)
        except ValueError:
            client.cancel_file()
            raise
        if not incoming.is_complete():
            return None
        client.cancel_file()
        data = decrypt_file(client.aes_key, incoming.get_content())
        if len(data) != original_size:
            raise ValueError("The decrypted size is not the original size")
        path = self.save_pending_file(client, file_name, data)
        client.add_pending_file(file_name, path)
        crc = memcrc(data)
        print(f"File received: {file_name} ({len(data)} bytes), cksum {crc}")
        return build_response(RESPONSE_FILE_CRC, build_file_crc_payload(
            client_id, content_size, name_field, crc))

    def client_folder(self, client):
        """The client's own folder, its name is the client ID in hex."""
        return os.path.join(self.files_folder,
                            uuid.UUID(bytes=client.client_id).hex)

    def save_pending_file(self, client, file_name, data):
        """Saves the file in the pending folder of the client
        and returns its path. The last verified version stays as it is.
        """
        folder = os.path.join(self.client_folder(client), PENDING_FOLDER)
        os.makedirs(folder, exist_ok=True)
        path = os.path.join(folder, file_name)
        with open(path, "wb") as file:
            file.write(data)
        return path

    def find_pending_file(self, client_id, payload):
        """For requests 900-902 - finds the client and checks that this file
        is one of the files that wait for its answer.
        Raises ValueError otherwise.
        """
        file_name = parse_file_name(payload)
        client = self.registry.find_by_id(client_id)
        if client is None or file_name not in client.pending_files:
            raise ValueError("Unknown client, or no such file is waiting")
        return client, file_name

    def handle_crc_ok(self, conn, client_id, payload):
        """Request 900 - the cksums match,
        so the file moves from the pending folder to the client's folder
        and replaces the old version if there is one (1604).
        """
        client, file_name = self.find_pending_file(client_id, payload)
        path = os.path.join(self.client_folder(client), file_name)
        os.replace(client.pending_files[file_name].path, path)
        client.verify_file(file_name, path)
        print(f"File verified: {file_name}")
        return build_response(RESPONSE_ACKNOWLEDGE, client_id)

    def handle_crc_retry(self, conn, client_id, payload):
        """Request 901 - the cksums don't match and the client is going
        to send the file again. Nothing is sent back.
        """
        client, file_name = self.find_pending_file(client_id, payload)
        self.drop_pending_file(client, file_name)
        print(f"Wrong cksum, the file will be sent again: {file_name}")

    def handle_crc_abort(self, conn, client_id, payload):
        """Request 902 - the cksums didn't match for the fourth time
        so the client aborts the transfer (1604).
        The last verified version stays.
        """
        client, file_name = self.find_pending_file(client_id, payload)
        self.drop_pending_file(client, file_name)
        print(f"Wrong cksum for the fourth time: {file_name}")
        return build_response(RESPONSE_ACKNOWLEDGE, client_id)


def main():
    """Reads the port and runs the server."""
    port = read_port()
    server = Server(port)
    try:
        server.listen()
    except OSError as err:
        print(f"The server cannot listen on port {port}: {err}")
        return
    print(f"The server is listening on port {port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("The server stopped")


if __name__ == "__main__":
    main()
