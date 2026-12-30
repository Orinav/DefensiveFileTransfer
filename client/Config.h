#pragma once
#include <string>
#include <vector>

// transfer.json information: the server, the client's name and the files to send.
struct TransferInfo
{
    std::string serverIp;
    unsigned short serverPort;
    std::string clientName;
    std::vector<std::string> files;
};

// me.info information: the client's name, its ID and its private key.
struct MeInfo
{
    std::string name;
    std::string clientId;
    std::string privateKey;
};

std::string readTextFile(const std::string& path);
TransferInfo readTransferInfo(const std::string& path);
std::string toHex(const std::string& bytes);
std::string fromHex(const std::string& text);
void writeMeInfo(const std::string& path, const MeInfo& info);
MeInfo readMeInfo(const std::string& path);
void writePrivateKey(const std::string& path, const std::string& privateKey);
std::string readPrivateKey(const std::string& path);
std::string readBinaryFile(const std::string& path);
std::string fileNameFromPath(const std::string& path);
