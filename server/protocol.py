import string
import struct

SERVER_VERSION = 3

CLIENT_ID_SIZE = 16
NAME_SIZE = 255
PUBLIC_KEY_SIZE = 160
FILE_NAME_SIZE = 255

REQUEST_HEADER_FORMAT = f"<{CLIENT_ID_SIZE}sBHI"
REQUEST_HEADER_SIZE = struct.calcsize(REQUEST_HEADER_FORMAT)

# REQUESTS CODES
REQUEST_REGISTER = 825
REQUEST_SEND_PUBLIC_KEY = 826
REQUEST_RECONNECT = 827
REQUEST_SEND_FILE = 828
REQUEST_CRC_OK = 900
REQUEST_CRC_RETRY = 901
REQUEST_CRC_ABORT = 902

RESPONSE_HEADER_FORMAT = "<BHI"

# RESPONSES CODES
RESPONSE_REGISTER_OK = 1600
RESPONSE_REGISTER_FAILED = 1601
RESPONSE_PUBLIC_KEY_OK = 1602
RESPONSE_FILE_CRC = 1603
RESPONSE_ACKNOWLEDGE = 1604
RESPONSE_RECONNECT_OK = 1605
RESPONSE_RECONNECT_REJECTED = 1606
RESPONSE_GENERAL_ERROR = 1607

MAX_PAYLOAD_SIZE = 10*1024*1024  # 10MB, to prevent DoS

VALID_FILE_NAME_CHARACTERS = (string.ascii_letters + string.digits
                              + "._- ,()")

FILE_REQUEST_FORMAT = f"<IIHH{FILE_NAME_SIZE}s"
FILE_REQUEST_FIXED_SIZE = struct.calcsize(FILE_REQUEST_FORMAT)
MAX_FILE_SIZE = 50*1024*1024  # 50MB, to prevent DoS

FILE_CRC_FORMAT = f"<{CLIENT_ID_SIZE}sI{FILE_NAME_SIZE}sI"


def parse_request_header(header_bytes):
    """Splits a request header into client ID, version, code and payload size.
    struct raises an error if the header isn't the right size.
    """
    header_fields = struct.unpack(REQUEST_HEADER_FORMAT, header_bytes)
    return header_fields


def build_response(code, payload):
    """Builds a full response, the header and then the payload.
    The size in the header is taken from the payload so they always match.
    """
    header = struct.pack(
        RESPONSE_HEADER_FORMAT, SERVER_VERSION, code, len(payload))
    return header + payload


def extract_request(buffer):
    """Takes one complete request from the start of the buffer.
    Returns (request, rest) or (None, buffer)
    if the request hasn't fully arrived
    Raises ValueError if the payload size is too big.
    """
    if len(buffer) < REQUEST_HEADER_SIZE:
        return None, buffer

    header_bytes = buffer[0:REQUEST_HEADER_SIZE]
    client_id, version, code, payload_size = parse_request_header(header_bytes)

    if payload_size > MAX_PAYLOAD_SIZE:
        raise ValueError(f"The maximum payload size is {MAX_PAYLOAD_SIZE}")

    total_size = REQUEST_HEADER_SIZE + payload_size
    if len(buffer) < total_size:
        return None, buffer

    payload = buffer[REQUEST_HEADER_SIZE:total_size]
    remaining = buffer[total_size:]
    return (client_id, version, code, payload), remaining


def parse_text_field(field_bytes, size):
    """Reads a fixed size text field, ASCII text that ends with a zero byte.
    Raises ValueError if the size is wrong or there's no zero byte or
    the text is empty or it isn't ASCII.
    """
    if len(field_bytes) != size:
        raise ValueError(f"A text field must be {size} bytes")

    end = -1
    for position in range(len(field_bytes)):
        if field_bytes[position] == 0:
            end = position
            break
    if end == -1:
        raise ValueError("The text is not null-terminated")
    if end == 0:
        raise ValueError("The text is empty")

    text_bytes = field_bytes[:end]
    for byte in text_bytes:
        if byte > 127:
            raise ValueError("The text is not ASCII")
    return text_bytes.decode("utf-8")


def parse_name(name_bytes):
    """The name field of requests 825, 826 and 827."""
    return parse_text_field(name_bytes, NAME_SIZE)


def parse_public_key_request(payload):
    """Splits the payload of request 826 into the name and the public key.
    Raises ValueError if the payload is not the correct size.
    """
    expected_size = NAME_SIZE + PUBLIC_KEY_SIZE
    if len(payload) != expected_size:
        raise ValueError(f"A public key request must be {expected_size} bytes")

    name = parse_name(payload[:NAME_SIZE])
    public_key = payload[NAME_SIZE:]
    return name, public_key


def parse_file_name(file_name_bytes):
    """The file name field of requests 828, 900, 901 and 902.
    Only letters, digits, spaces and the characters . _ - , ( ) are allowed.
    The file name can't start or end with a dot or a space
    (Windows drops them from the end of a name).
    Raises ValueError if one of the above is violated.
    """
    file_name = parse_text_field(file_name_bytes, FILE_NAME_SIZE)
    if file_name[0] in ". " or file_name[-1] in ". ":
        raise ValueError("A file name must not start or end with "
                         "a dot or a space")
    for character in file_name:
        if character not in VALID_FILE_NAME_CHARACTERS:
            raise ValueError("A file name has a forbidden character")
    return file_name


def parse_file_request(payload):
    """Splits the payload of request 828 into its fields
    and the piece of the file in this packet.
    Raises ValueError if one of the fields is wrong.
    """
    if len(payload) < FILE_REQUEST_FIXED_SIZE:
        raise ValueError("The payload is too short for a file request")

    fixed_part = payload[:FILE_REQUEST_FIXED_SIZE]
    fields = struct.unpack(FILE_REQUEST_FORMAT, fixed_part)
    (content_size, original_size, packet_number,
     total_packets, name_field) = fields

    if packet_number < 1 or packet_number > total_packets:
        raise ValueError("The packet number is out of range")
    if content_size > MAX_FILE_SIZE or original_size > MAX_FILE_SIZE:
        raise ValueError("The file is too large")

    file_name = parse_file_name(name_field)
    content = payload[FILE_REQUEST_FIXED_SIZE:]
    return (content_size, original_size, packet_number, total_packets,
            file_name, name_field, content)


def build_file_crc_payload(client_id, content_size, name_field, crc):
    """The payload of response 1603: client ID, encrypted size, file name
    field and the cksum.
    """
    return struct.pack(
        FILE_CRC_FORMAT, client_id, content_size, name_field, crc)
