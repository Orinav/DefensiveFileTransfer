#include "Client.h"
#include "AESWrapper.h"
#include "Base64Wrapper.h"
#include "Cksum.h"
#include "Config.h"
#include "Connection.h"
#include "Protocol.h"
#include "RSAWrapper.h"
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>

// Receives one whole response - the header and then the payload.
// Throws a runtime error if the payload is bigger than any real response.
Response receiveResponse(boost::asio::ip::tcp::socket& socket)
{
    ResponseHeader header = parseResponseHeader(receiveExactly(socket, RESPONSE_HEADER_SIZE));
    if (header.payloadSize > MAX_RESPONSE_PAYLOAD_SIZE)
    {
        throw std::runtime_error("The server sent a response that is too large");
    }
    Response response;
    response.code = header.code;
    response.payload = receiveExactly(socket, header.payloadSize);
    return response;
}

// Sends a request and returns the response.
// On 1607 it prints "server responded with an error" and sends it again, up to MAX_RETRIES times.
// Throws a runtime error if the server still answers 1607 after MAX_RETRIES tries.
Response sendAndReceive(boost::asio::ip::tcp::socket& socket, const std::string& request)
{
    for (size_t attempt = 0; attempt <= MAX_RETRIES; attempt++)
    {
        sendAll(socket, request);
        Response response = receiveResponse(socket);
        if (response.code != RESPONSE_GENERAL_ERROR)
        {
            return response;
        }
        std::cout << "server responded with an error" << std::endl;
    }
    std::stringstream message;
    message << "Request " << fromLittleEndian(request, CLIENT_ID_SIZE + VERSION_SIZE, CODE_SIZE) << " failed: the server responded with an error " << MAX_RETRIES + 1 << " times";
    throw std::runtime_error(message.str());
}

// Throws a runtime error if the response doesn't have the expected code and payload size.
void checkResponse(const Response& response, unsigned short code, size_t payloadSize)
{
    if (response.code != code || response.payload.size() != payloadSize)
    {
        std::stringstream message;
        message << "Expected response " << code << " with " << payloadSize << " bytes, but got response " << response.code << " with " << response.payload.size() << " bytes";
        throw std::runtime_error(message.str());
    }
}

// Takes the AES key out of the payload of 1602 or 1605.
// checks our ID, decrypts the key with the private key and checks its size.
// Throws a runtime error if the payload doesn't start with our ID or the AES key has a wrong size.
std::string openAesKey(RSAPrivateWrapper& keys, const std::string& payload, const std::string& clientId)
{
    if (payload.substr(0, CLIENT_ID_SIZE) != clientId)
    {
        throw std::runtime_error("The server answered with another client ID");
    }
    std::string aesKey = keys.decrypt(payload.substr(CLIENT_ID_SIZE));
    if (aesKey.size() != AESWrapper::DEFAULT_KEYLENGTH)
    {
        throw std::runtime_error("The AES key from the server has a wrong size");
    }
    return aesKey;
}

// Registers as a new client - request 825 for an ID, new RSA keys, request 826 for the AES key,
// then saves me.info and priv.key.
// Throws runtime error if the server refuses to register the client.
Session registerClient(boost::asio::ip::tcp::socket& socket, const std::string& name)
{
    std::string noId(CLIENT_ID_SIZE, '\0');
    Response response = sendAndReceive(socket, buildRequest(noId, REQUEST_REGISTER, makeTextField(name, NAME_SIZE)));
    if (response.code == RESPONSE_REGISTER_FAILED)
    {
        throw std::runtime_error("The server refused to register the name " + name + " (it may be registered already)");
    }
    checkResponse(response, RESPONSE_REGISTER_OK, CLIENT_ID_SIZE);

    Session session;
    session.clientId = response.payload;
    RSAPrivateWrapper keys;
    response = sendAndReceive(socket, buildRequest(session.clientId, REQUEST_SEND_PUBLIC_KEY, makeTextField(name, NAME_SIZE) + keys.getPublicKey()));
    checkResponse(response, RESPONSE_PUBLIC_KEY_OK, CLIENT_ID_SIZE + ENCRYPTED_AES_KEY_SIZE);
    session.aesKey = openAesKey(keys, response.payload, session.clientId);

    MeInfo me;
    me.name = name;
    me.clientId = session.clientId;
    me.privateKey = Base64Wrapper::encode(keys.getPrivateKey());
    writeMeInfo(ME_INFO_PATH, me);
    writePrivateKey(PRIVATE_KEY_PATH, me.privateKey);
    return session;
}

// Request 827 with the name and ID from me.info, and the private key from priv.key (no new keys are made).
// Returns false if the server answers 1606.
bool reconnectClient(boost::asio::ip::tcp::socket& socket, const MeInfo& me, Session& session)
{
    Response response = sendAndReceive(socket, buildRequest(me.clientId, REQUEST_RECONNECT, makeTextField(me.name, NAME_SIZE)));
    if (response.code == RESPONSE_RECONNECT_REJECTED)
    {
        return false;
    }
    checkResponse(response, RESPONSE_RECONNECT_OK, CLIENT_ID_SIZE + ENCRYPTED_AES_KEY_SIZE);

    RSAPrivateWrapper keys(Base64Wrapper::decode(readPrivateKey(PRIVATE_KEY_PATH)));
    session.clientId = me.clientId;
    session.aesKey = openAesKey(keys, response.payload, session.clientId);
    return true;
}

// Reads a file and encrypts it. Nothing is sent here, so if it fails the client can go on to the next file.
OutgoingFile prepareFile(const Session& session, const std::string& path)
{
    OutgoingFile file;
    file.name = fileNameFromPath(path);
    std::string data = readBinaryFile(path);
    file.cksum = (unsigned int)memcrc(data.c_str(), data.size());
    AESWrapper aes((const unsigned char*)session.aesKey.c_str(), (unsigned int)session.aesKey.size());
    std::string encrypted = aes.encrypt(data.c_str(), (unsigned int)data.size());
    file.encryptedSize = encrypted.size();
    file.requests = buildFileRequests(session.clientId, file.name, encrypted, data.size());
    return file;
}

// Sends the packets of one file (request 828) and checks that response 1603 is about this file.
// Returns the cksum that the server has calculated.
// Throws runtime error if the response isn't 1603 about this file.
unsigned int sendFileOnce(boost::asio::ip::tcp::socket& socket, const Session& session, const OutgoingFile& file)
{
    Response response = sendAndReceive(socket, file.requests);
    checkResponse(response, RESPONSE_FILE_CRC, FILE_CRC_PAYLOAD_SIZE);

    size_t nameAt = CLIENT_ID_SIZE + CONTENT_SIZE_SIZE;
    size_t cksumAt = nameAt + FILE_NAME_SIZE;
    if (response.payload.substr(0, CLIENT_ID_SIZE) != session.clientId || fromLittleEndian(response.payload, CLIENT_ID_SIZE, CONTENT_SIZE_SIZE) != file.encryptedSize || response.payload.substr(nameAt, FILE_NAME_SIZE) != makeTextField(file.name, FILE_NAME_SIZE))
    {
        throw std::runtime_error("Response 1603 does not match the file " + file.name);
    }
    return fromLittleEndian(response.payload, cksumAt, CKSUM_SIZE);
}

// Sends request 900 or 902 and checks that the answer is 1604 with our ID.
// Throws runtime error if the answer isn't with the right client ID.
void sendCksumResult(boost::asio::ip::tcp::socket& socket, const Session& session, unsigned short code, const std::string& nameField)
{
    Response response = sendAndReceive(socket, buildRequest(session.clientId, code, nameField));
    checkResponse(response, RESPONSE_ACKNOWLEDGE, CLIENT_ID_SIZE);
    if (response.payload != session.clientId)
    {
        throw std::runtime_error("The server answered with another client ID");
    }
}

// Sends one file, If the cksums match it sends 900.
// If not, it sends 901 and the file again, up to MAX_CKSUM_RETRIES times, and then 902.
// Returns true if the file was verified.
bool sendFile(boost::asio::ip::tcp::socket& socket, const Session& session, const OutgoingFile& file)
{
    std::string nameField = makeTextField(file.name, FILE_NAME_SIZE);

    for (size_t attempt = 0; attempt <= MAX_CKSUM_RETRIES; attempt++)
    {
        unsigned int serverCksum = sendFileOnce(socket, session, file);
        if (serverCksum == file.cksum)
        {
            sendCksumResult(socket, session, REQUEST_CRC_OK, nameField);
            return true;
        }
        if (attempt < MAX_CKSUM_RETRIES)
        {
            std::cout << "The cksum of " << file.name << " does not match, sending it again" << std::endl;
            sendAll(socket, buildRequest(session.clientId, REQUEST_CRC_RETRY, nameField));
        }
    }
    sendCksumResult(socket, session, REQUEST_CRC_ABORT, nameField);
    return false;
}

// Reconnects if me.info exists. If it doesn't or if the server answers 1606 then it registers as a new client with the name from transfer.json.
Session startSession(boost::asio::ip::tcp::socket& socket, const std::string& name)
{
    Session session;
    std::ifstream meInfoFile(ME_INFO_PATH);
    if (meInfoFile)
    {
        meInfoFile.close();
        MeInfo me = readMeInfo(ME_INFO_PATH);
        if (reconnectClient(socket, me, session))
        {
            std::cout << "Reconnected as " << me.name << std::endl;
            return session;
        }
        std::cout << "The server does not know " << me.name << ", registering as a new client" << std::endl;
    }
    session = registerClient(socket, name);
    std::cout << "Registered as " << name << std::endl;
    return session;
}
