#pragma once
#include <boost/asio.hpp>
#include <string>

void connectToServer(boost::asio::io_context& ioContext, boost::asio::ip::tcp::socket& socket, const std::string& ip, unsigned short port);
void sendAll(boost::asio::ip::tcp::socket& socket, const std::string& data);
std::string receiveExactly(boost::asio::ip::tcp::socket& socket, size_t size);
