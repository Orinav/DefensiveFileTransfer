#include "Config.h"
#include "Protocol.h"
#include <boost/json.hpp>  // boost::json reads transfer.json(was approved by the course forum, using vcpkg)
#include <fstream>
#include <stdexcept>
#include <sstream>

// The legal range of a port number.
const long long MINIMAL_PORT = 1;
const long long MAXIMAL_PORT = 65535;

const size_t MAX_CLIENT_NAME_LENGTH = 100;

// The hex digits.
const std::string HEX_DIGITS = "0123456789abcdef";

// The characters of Base64 text - letters, digits, +, /, =
const std::string BASE64_CHARACTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";

// Reads a whole text file, line by line.
// Throws a runtime error if the file can't be opened.
std::string readTextFile(const std::string& path)
{
    std::ifstream file(path);
    if (!file)
    {
        throw std::runtime_error("Cannot open the file " + path);
    }
    std::string content;
    std::string line;
    while (std::getline(file, line))
    {
        content += line;
        content += "\n";
    }
    return content;
}

// Returns the JSON object under `key`.
// Throws a runtime error if the key is missing or isn't a JSON object.
boost::json::object getObject(const boost::json::object& parent, const std::string& key)
{
    if (!parent.contains(key) || !parent.at(key).is_object())
    {
        throw std::runtime_error("In transfer.json, \"" + key + "\" is missing or is not an object");
    }
    return parent.at(key).as_object();
}

// Return the text under `key`.
// Throws a runtime error if the key is missing or isn't text.
std::string getString(const boost::json::object& parent, const std::string& key)
{
    if (!parent.contains(key) || !parent.at(key).is_string())
    {
        throw std::runtime_error("In transfer.json, \"" + key + "\" is missing or is not text");
    }
    return std::string(parent.at(key).as_string());
}

// Returns the port under `key`, a whole number from MINIMAL_PORT to MAXIMAL_PORT.
// Throws a runtime error if the key is missing, isn't a whole number or the port is out of that range.
unsigned short getPort(const boost::json::object& parent, const std::string& key)
{
    if (!parent.contains(key) || !parent.at(key).is_int64())
    {
        throw std::runtime_error("In transfer.json, \"" + key + "\" is missing or is not a whole number");
    }
    long long port = parent.at(key).as_int64();
    if (port < MINIMAL_PORT || port > MAXIMAL_PORT)
    {
        throw std::runtime_error("In transfer.json, the port is out of range");
    }
    return (unsigned short)port;
}

// Returns the list of texts under `key`.
// Throws a runtime error if the key is missing or isn't a list, if the list is empty or if one of its items isn't text.
std::vector<std::string> getStringList(const boost::json::object& parent, const std::string& key)
{
    if (!parent.contains(key) || !parent.at(key).is_array())
    {
        throw std::runtime_error("In transfer.json, \"" + key + "\" is missing or is not a list");
    }
    boost::json::array items = parent.at(key).as_array();
    if (items.empty())
    {
        throw std::runtime_error("In transfer.json, \"" + key + "\" is an empty list");
    }
    std::vector<std::string> texts;
    for (size_t i = 0; i < items.size(); i++)
    {
        if (!items[i].is_string())
        {
            throw std::runtime_error("In transfer.json, an item of \"" + key + "\" is not text");
        }
        texts.push_back(std::string(items[i].as_string()));
    }
    return texts;
}

// Reads transfer.json: the server's address and port, the client's name and the files to send.
// Throws a runtime error if the file doesn't hold a JSON object, or if the client name is longer than MAX_CLIENT_NAME_LENGTH characters.
TransferInfo readTransferInfo(const std::string& path)
{
    boost::json::value root = boost::json::parse(readTextFile(path));
    if (!root.is_object())
    {
        throw std::runtime_error("transfer.json must hold a JSON object");
    }
    boost::json::object server = getObject(root.as_object(), "server");

    TransferInfo info;
    info.serverIp = getString(server, "ip");
    info.serverPort = getPort(server, "port");
    info.clientName = getString(server, "client");
    if (info.clientName.size() > MAX_CLIENT_NAME_LENGTH)
    {
        std::stringstream message;
        message << "In transfer.json, the client name is longer than " << MAX_CLIENT_NAME_LENGTH << " characters";
        throw std::runtime_error(message.str());
    }
    info.files = getStringList(root.as_object(), "files");
    return info;
}

// Turns every byte into two hex digits.
std::string toHex(const std::string& bytes)
{
    std::string text;
    for (size_t i = 0; i < bytes.size(); i++)
    {
        unsigned char byte = (unsigned char)bytes[i];
        text += HEX_DIGITS[byte >> 4];
        text += HEX_DIGITS[byte & 0x0F];
    }
    return text;
}

// Returns the value of one hex digit.
// Throws a runtime error if the character isn't a hex digit.
unsigned char hexValue(char digit)
{
    for (size_t i = 0; i < HEX_DIGITS.size(); i++)
    {
        if (HEX_DIGITS[i] == digit)
        {
            return (unsigned char)i;
        }
    }
    throw std::runtime_error("A character that is not a hex digit");
}

// Turns hex text into bytes, two digits for each byte.
// Throws a runtime error if the text has an odd length.
std::string fromHex(const std::string& text)
{
    if (text.size() % 2 != 0)
    {
        throw std::runtime_error("Hex text must have an even length");
    }
    std::string bytes;
    for (size_t i = 0; i < text.size(); i += 2)
    {
        unsigned char high = hexValue(text[i]);
        unsigned char low = hexValue(text[i + 1]);
        bytes += (char)((high << 4) | low);
    }
    return bytes;
}

// True if the text has a line break (if yes it would break the lines of me.info).
bool hasLineBreak(const std::string& text)
{
    for (size_t i = 0; i < text.size(); i++)
    {
        if (text[i] == '\n')
        {
            return true;
        }
    }
    return false;
}

// Writes me.info - the name, the ID as hex and the private key, one per line.
// Throws a runtime error if the name or the private key has a line break or if the file can't be created or written.
void writeMeInfo(const std::string& path, const MeInfo& info)
{
    if (hasLineBreak(info.name) || hasLineBreak(info.privateKey))
    {
        throw std::runtime_error("A line of me.info cannot have a line break");
    }
    std::ofstream file(path);
    if (!file)
    {
        throw std::runtime_error("Cannot create the file " + path);
    }
    file << info.name << "\n";
    file << toHex(info.clientId) << "\n";
    file << info.privateKey << "\n";
    if (!file)
    {
        throw std::runtime_error("Cannot write the file " + path);
    }
}

// Reads the name, the ID and the private key from me.info.
// Throws a runtime error if the file can't be opened, doesn't have three lines, has an empty name or key line or if the ID isn't CLIENT_ID_SIZE * 2 characters long.
MeInfo readMeInfo(const std::string& path)
{
    std::ifstream file(path);
    if (!file)
    {
        throw std::runtime_error("Cannot open the file " + path);
    }
    std::string name;
    std::string idText;
    std::string privateKey;
    std::getline(file, name);
    std::getline(file, idText);
    std::getline(file, privateKey);
    if (!file)
    {
        throw std::runtime_error("me.info must have three lines");
    }
    if (name.empty() || privateKey.empty())
    {
        throw std::runtime_error("me.info has an empty line");
    }
    if (idText.size() != CLIENT_ID_SIZE * 2)
    {
        throw std::runtime_error("The ID in me.info has a wrong length");
    }

    MeInfo info;
    info.name = name;
    info.clientId = fromHex(idText);
    info.privateKey = privateKey;
    return info;
}

// True if the letter is one of the characters.
bool isOneOf(char letter, const std::string& characters)
{
    for (size_t i = 0; i < characters.size(); i++)
    {
        if (characters[i] == letter)
        {
            return true;
        }
    }
    return false;
}

// Checks that the private key is Base64 text.
// Throws a runtime error if the key is empty or has a character that isn't used in Base64.
void checkPrivateKey(const std::string& privateKey)
{
    if (privateKey.empty())
    {
        throw std::runtime_error("The private key is empty");
    }
    for (size_t i = 0; i < privateKey.size(); i++)
    {
        if (!isOneOf(privateKey[i], BASE64_CHARACTERS))
        {
            throw std::runtime_error("The private key is not Base64 text");
        }
    }
}

// Writes the private key to priv.key as one line.
// Throws a runtime error if the file can't be created or written.
void writePrivateKey(const std::string& path, const std::string& privateKey)
{
    checkPrivateKey(privateKey);
    std::ofstream file(path);
    if (!file)
    {
        throw std::runtime_error("Cannot create the file " + path);
    }
    file << privateKey << "\n";
    if (!file)
    {
        throw std::runtime_error("Cannot write the file " + path);
    }
}

// Reads the private key from priv.key.
// Throws a runtime error if the file can't be opened or is empty (has no line).
std::string readPrivateKey(const std::string& path)
{
    std::ifstream file(path);
    if (!file)
    {
        throw std::runtime_error("Cannot open the file " + path);
    }
    std::string privateKey;
    std::getline(file, privateKey);
    if (!file)
    {
        throw std::runtime_error("priv.key has no line");
    }
    checkPrivateKey(privateKey);
    return privateKey;
}

// Reads all the bytes of a file to send (in binary mode).
// Throws a runtime error if the file can't be opened or it's bigger than MAX_FILE_SIZE.
std::string readBinaryFile(const std::string& path)
{
    std::ifstream file(path, std::ios::binary);
    if (!file)
    {
        throw std::runtime_error("Cannot open the file " + path);
    }
    std::stringstream content;
    content << file.rdbuf();
    std::string data = content.str();
    if (data.size() > MAX_FILE_SIZE)
    {
        throw std::runtime_error("The file " + path + " is too large");
    }
    return data;
}

// The file name at the end of a path (after the last \ or /).
// Throws a runtime error if the name is empty, starts or ends with a dot or a space, or has a character the server doesn't allow.
std::string fileNameFromPath(const std::string& path)
{
    size_t start = 0;
    for (size_t i = 0; i < path.size(); i++)
    {
        if (path[i] == '\\' || path[i] == '/')
        {
            start = i + 1;
        }
    }
    std::string fileName = path.substr(start);

    if (fileName.empty() || isOneOf(fileName[0], ". ") || isOneOf(fileName[fileName.size() - 1], ". "))
    {
        throw std::runtime_error("No legal file name in the path " + path);
    }
    for (size_t i = 0; i < fileName.size(); i++)
    {
        if (!isOneOf(fileName[i], LEGAL_FILE_NAME_CHARACTERS))
        {
            throw std::runtime_error("The file name " + fileName + " has a character the server does not allow");
        }
    }
    return fileName;
}