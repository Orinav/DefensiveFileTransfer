#pragma once
#include <string>

const size_t CLIENT_ID_SIZE = 16;
const size_t VERSION_SIZE = 1;
const size_t CODE_SIZE = 2;
const size_t PAYLOAD_SIZE_SIZE = 4;
const size_t NAME_SIZE = 255;
const size_t PUBLIC_KEY_SIZE = 160;
const size_t ENCRYPTED_AES_KEY_SIZE = 128;
const size_t FILE_NAME_SIZE = 255;

const size_t REQUEST_HEADER_SIZE = CLIENT_ID_SIZE + VERSION_SIZE + CODE_SIZE + PAYLOAD_SIZE_SIZE;
const size_t RESPONSE_HEADER_SIZE = VERSION_SIZE + CODE_SIZE + PAYLOAD_SIZE_SIZE;

// The largest number that fits in the 4-byte payload size field.
const size_t LARGEST_PAYLOAD_SIZE = 0xFFFFFFFF;

// The largest file the server accepts (50 MB, like MAX_FILE_SIZE in protocol.py).
const size_t MAX_FILE_SIZE = 50 * 1024 * 1024;

const size_t CONTENT_SIZE_SIZE = 4;
const size_t ORIGINAL_SIZE_SIZE = 4;
const size_t PACKET_NUMBER_SIZE = 2;
const size_t TOTAL_PACKETS_SIZE = 2;
const size_t CKSUM_SIZE = 4;

// How many bytes of the encrypted file go in each packet (request 828).
const size_t PACKET_CONTENT_SIZE = 64 * 1024;
// The most packets a file can have, since the total packets field is only 2 bytes.
const size_t LARGEST_TOTAL_PACKETS = 0xFFFF;

// Response 1603 is the largest response, so its payload size is also the most the client accepts.
const size_t FILE_CRC_PAYLOAD_SIZE = CLIENT_ID_SIZE + CONTENT_SIZE_SIZE + FILE_NAME_SIZE + CKSUM_SIZE;
const size_t MAX_RESPONSE_PAYLOAD_SIZE = FILE_CRC_PAYLOAD_SIZE;

// The characters the server allows in a file name (like protocol.py).
const std::string LEGAL_FILE_NAME_CHARACTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._- ,()";

const unsigned char CLIENT_VERSION = 3;

// REQUESTS CODES
const unsigned short REQUEST_REGISTER = 825;
const unsigned short REQUEST_SEND_PUBLIC_KEY = 826;
const unsigned short REQUEST_RECONNECT = 827;
const unsigned short REQUEST_SEND_FILE = 828;
const unsigned short REQUEST_CRC_OK = 900;
const unsigned short REQUEST_CRC_RETRY = 901;
const unsigned short REQUEST_CRC_ABORT = 902;


// RESPONSES CODES
const unsigned short RESPONSE_REGISTER_OK = 1600;
const unsigned short RESPONSE_REGISTER_FAILED = 1601;
const unsigned short RESPONSE_PUBLIC_KEY_OK = 1602;
const unsigned short RESPONSE_FILE_CRC = 1603;
const unsigned short RESPONSE_ACKNOWLEDGE = 1604;
const unsigned short RESPONSE_RECONNECT_OK = 1605;
const unsigned short RESPONSE_RECONNECT_REJECTED = 1606;
const unsigned short RESPONSE_GENERAL_ERROR = 1607;

// The three fields of a response header.
struct ResponseHeader
{
    unsigned char version;
    unsigned short code;
    unsigned int payloadSize;
};

std::string toLittleEndian(unsigned int value, size_t size);
unsigned int fromLittleEndian(const std::string& bytes, size_t start, size_t size);
std::string makeTextField(const std::string& text, size_t size);
std::string buildRequest(const std::string& clientId, unsigned short code, const std::string& payload);
ResponseHeader parseResponseHeader(const std::string& header);
std::string buildFileRequests(const std::string& clientId, const std::string& fileName, const std::string& encrypted, size_t originalSize);
