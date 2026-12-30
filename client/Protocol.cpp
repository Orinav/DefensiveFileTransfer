#include "Protocol.h"
#include <stdexcept>

// Turns value into size bytes, the lowest byte first (little-endian).
std::string toLittleEndian(unsigned int value, size_t size)
{
    std::string bytes;
    for (size_t i = 0; i < size; i++)
    {
        bytes += (char)(value & 0xFF);
        value = value >> 8;
    }
    return bytes;
}

// Reads size bytes from start as a little-endian number.
// Throws an invalid argument error if there aren't size bytes from start to the end.
unsigned int fromLittleEndian(const std::string& bytes, size_t start, size_t size)
{
    if (start + size > bytes.size())
    {
        throw std::invalid_argument("Not enough bytes for the number");
    }
    unsigned int value = 0;
    for (size_t i = 0; i < size; i++)
    {
        unsigned int byte = (unsigned char)bytes[start + i];
        value = value | (byte << (8 * i));
    }
    return value;
}

// Builds a text field of exactly size bytes -  the text and then zeros.
// Throws an invalid argument error if the text is empty, doesn't fit in the field with a zero after it or has a zero byte or a character that isn't ASCII.
std::string makeTextField(const std::string& text, size_t size)
{
    if (text.empty() || text.size() >= size)
    {
        throw std::invalid_argument("The text does not fit in its field");
    }
    for (size_t i = 0; i < text.size(); i++)
    {
        unsigned char letter = (unsigned char)text[i];
        if (letter == '\0' || letter > 127)
        {
            throw std::invalid_argument("The text must be ASCII, without zeros");
        }
    }
    std::string field = text;
    while (field.size() < size)
    {
        field += '\0';
    }
    return field;
}

// Builds a full request - client ID, version, code, payload size and then the payload.
// Throws an invalid argument error if the client ID isn't CLIENT_ID_SIZE bytes or the payload is bigger than LARGEST_PAYLOAD_SIZE.
std::string buildRequest(const std::string& clientId, unsigned short code, const std::string& payload)
{
    if (clientId.size() != CLIENT_ID_SIZE)
    {
        throw std::invalid_argument("The client ID has a wrong size");
    }
    if (payload.size() > LARGEST_PAYLOAD_SIZE)
    {
        throw std::invalid_argument("The payload is too big for its size field");
    }
    std::string request = clientId;
    request += (char)CLIENT_VERSION;
    request += toLittleEndian(code, CODE_SIZE);
    request += toLittleEndian((unsigned int)payload.size(), PAYLOAD_SIZE_SIZE);
    request += payload;
    return request;
}

// Splits a response header into version, code and payload size.
// Throws an invalid argument error if the header isn't RESPONSE_HEADER_SIZE bytes.
ResponseHeader parseResponseHeader(const std::string& header)
{
    if (header.size() != RESPONSE_HEADER_SIZE)
    {
        throw std::invalid_argument("A response header has a wrong size");
    }
    ResponseHeader result;
    result.version = (unsigned char)header[0];
    result.code = (unsigned short)fromLittleEndian(header, VERSION_SIZE, CODE_SIZE);
    result.payloadSize = fromLittleEndian(header, VERSION_SIZE + CODE_SIZE, PAYLOAD_SIZE_SIZE);
    return result;
}

// Splits the encrypted file into packets of PACKET_CONTENT_SIZE bytes, each one a request 828, all one after the another.
// Throws an invalid argument error if the file or the encrypted file is bigger than MAX_FILE_SIZE or if it needs more than LARGEST_TOTAL_PACKETS packets.
std::string buildFileRequests(const std::string& clientId, const std::string& fileName, const std::string& encrypted, size_t originalSize)
{
    size_t totalPackets = (encrypted.size() + PACKET_CONTENT_SIZE - 1) / PACKET_CONTENT_SIZE;
    if (encrypted.size() > MAX_FILE_SIZE || originalSize > MAX_FILE_SIZE || totalPackets > LARGEST_TOTAL_PACKETS)
    {
        throw std::invalid_argument("The file is too large to send");
    }
    std::string requests;
    for (size_t number = 1; number <= totalPackets; number++)
    {
        std::string payload;
        payload += toLittleEndian((unsigned int)encrypted.size(), CONTENT_SIZE_SIZE);
        payload += toLittleEndian((unsigned int)originalSize, ORIGINAL_SIZE_SIZE);
        payload += toLittleEndian((unsigned int)number, PACKET_NUMBER_SIZE);
        payload += toLittleEndian((unsigned int)totalPackets, TOTAL_PACKETS_SIZE);
        payload += makeTextField(fileName, FILE_NAME_SIZE);
        payload += encrypted.substr((number - 1) * PACKET_CONTENT_SIZE, PACKET_CONTENT_SIZE);
        requests += buildRequest(clientId, REQUEST_SEND_FILE, payload);
    }
    return requests;
}
