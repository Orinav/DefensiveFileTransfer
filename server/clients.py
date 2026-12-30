import uuid


class IncomingFile:
    """A file whose packets are still on the way (request 828)."""

    def __init__(self, file_name, name_field, content_size, original_size,
                 total_packets):
        self.file_name = file_name
        self.name_field = name_field
        self.content_size = content_size
        self.original_size = original_size
        self.total_packets = total_packets
        self.next_packet = 1
        self.received_size = 0
        self.pieces = []

    def same_file_as(self, file_name, content_size, original_size,
                     total_packets):
        """Every packet repeats the details of its file.
        True if they're the same as the file we're collecting.
        """
        return (file_name == self.file_name
                and content_size == self.content_size
                and original_size == self.original_size
                and total_packets == self.total_packets)

    def add_packet(self, packet_number, piece):
        """Adds the next piece of the file.
        Raises ValueError if it isn't the packet we're waiting for,
        or if it's more data than was declared.
        """
        if packet_number != self.next_packet:
            raise ValueError(f"Expected packet {self.next_packet}, "
                             f"got packet {packet_number}")
        if self.received_size + len(piece) > self.content_size:
            raise ValueError("More content than the declared size")
        self.pieces.append(piece)
        self.received_size += len(piece)
        self.next_packet += 1

    def is_complete(self):
        """True once the last packet was added."""
        return self.next_packet > self.total_packets

    def get_content(self):
        """Joins all the pieces into the encrypted file.
        Raises ValueError if less data arrived than was declared.
        """
        if self.received_size != self.content_size:
            raise ValueError("Less content than the declared size")
        return b"".join(self.pieces)


class ReceivedFile:
    """A file that arrived completely and was saved to the disk.
    It isn't verified until the client sends request 900.
    """

    def __init__(self, file_name, path):
        self.file_name = file_name
        self.path = path
        self.verified = False


class Client:
    """Everything the server knows about one client."""

    def __init__(self, client_id, name):
        self.client_id = client_id
        self.name = name
        self.public_key = None
        self.aes_key = None
        self.incoming_file = None
        self.pending_files = {}
        self.files = {}

    def start_file(self, file_name, name_field, content_size, original_size,
                   total_packets):
        """Packet 1 arrived, so we start collecting a new file
        (a file that wasn't finished is replaced).
        """
        self.incoming_file = IncomingFile(file_name, name_field, content_size,
                                          original_size, total_packets)
        return self.incoming_file

    def cancel_file(self):
        """Forgets the file that was on the way,
        and its pieces leave the RAM.
        """
        self.incoming_file = None

    def add_pending_file(self, file_name, path):
        """Remembers a saved file that waits for request 900.
        A verified file with the same name isn't touched.
        """
        received = ReceivedFile(file_name, path)
        self.pending_files[file_name] = received
        return received

    def verify_file(self, file_name, path):
        """The pending file was approved and moved to path.
        Now it replaces the old file with the same name.
        """
        received = self.pending_files.pop(file_name)
        received.path = path
        received.verified = True
        self.files[file_name] = received
        return received


class ClientRegistry:
    """All the registered clients, kept in RAM."""

    def __init__(self):
        self.clients = {}

    def register(self, name):
        """Registers a new client with a random UUID.
        Raises ValueError if the name is already taken.
        """
        for existing_id in self.clients:
            if self.clients[existing_id].name == name:
                raise ValueError("This name is already registered")
        client_id = uuid.uuid4().bytes
        while client_id in self.clients:
            client_id = uuid.uuid4().bytes
        client = Client(client_id, name)
        self.clients[client_id] = client
        return client

    def find_by_id(self, client_id):
        """Returns the client with this ID,
        or None if this ID isn't registered.
        """
        if client_id in self.clients:
            return self.clients[client_id]
        return None
