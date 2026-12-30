#pragma once
#include "Config.h"
#include <boost/asio.hpp>
#include <string>

const size_t MAX_RETRIES = 3;
const size_t MAX_CKSUM_RETRIES = 3;

const std::string TRANSFER_INFO_PATH = "transfer.json";
const std::string ME_INFO_PATH = "me.info";
const std::string PRIVATE_KEY_PATH = "priv.key";

// A response from the server - its code and its payload.
struct Response
{
    unsigned short code;
    std::string payload;
};

// What the client needs to send files - its ID and the AES key from the server.
struct Session
{
    std::string clientId;
    std::string aesKey;
};

// A file that is ready to be sent - its name, its cksum and the requests (828) with its encrypted content.
struct OutgoingFile
{
    std::string name;
    unsigned int cksum;
    size_t encryptedSize;
    std::string requests;
};

Response receiveResponse(boost::asio::ip::tcp::socket& socket);
Response sendAndReceive(boost::asio::ip::tcp::socket& socket, const std::string& request);
Session registerClient(boost::asio::ip::tcp::socket& socket, const std::string& name);
bool reconnectClient(boost::asio::ip::tcp::socket& socket, const MeInfo& me, Session& session);
OutgoingFile prepareFile(const Session& session, const std::string& path);
unsigned int sendFileOnce(boost::asio::ip::tcp::socket& socket, const Session& session, const OutgoingFile& file);
bool sendFile(boost::asio::ip::tcp::socket& socket, const Session& session, const OutgoingFile& file);
Session startSession(boost::asio::ip::tcp::socket& socket, const std::string& name);
