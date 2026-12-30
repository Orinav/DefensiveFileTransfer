#include "Connection.h"
#include <sstream>

// Finds the server's address and connects the socket to it.
void connectToServer(boost::asio::io_context& ioContext, boost::asio::ip::tcp::socket& socket, const std::string& ip, unsigned short port)
{
    std::stringstream portText;
    portText << port;
    boost::asio::ip::tcp::resolver resolver(ioContext);
    boost::asio::connect(socket, resolver.resolve(ip, portText.str()));
}

// Sends all the bytes to the server.
void sendAll(boost::asio::ip::tcp::socket& socket, const std::string& data)
{
    boost::asio::write(socket, boost::asio::buffer(data));
}

// Waits until exactly `size` bytes arrive from the server and returns them.
std::string receiveExactly(boost::asio::ip::tcp::socket& socket, size_t size)
{
    std::string data(size, '\0');
    boost::asio::read(socket, boost::asio::buffer(data));
    return data;
}