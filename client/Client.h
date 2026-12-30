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

Response receiveResponse(boost::asio::ip::tcp::socket& socket);
Response sendAndReceive(boost::asio::ip::tcp::socket& socket, const std::string& request);
Session registerClient(boost::asio::ip::tcp::socket& socket, const std::string& name);
bool reconnectClient(boost::asio::ip::tcp::socket& socket, const MeInfo& me, Session& session);
unsigned int sendFileOnce(boost::asio::ip::tcp::socket& socket, const Session& session, const std::string& fileName, const std::string& requests, size_t contentSize);
bool sendFile(boost::asio::ip::tcp::socket& socket, const Session& session, const std::string& path);
Session startSession(boost::asio::ip::tcp::socket& socket, const std::string& name);
