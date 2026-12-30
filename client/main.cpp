#include <iostream>
#include <stdexcept>
#include "Client.h"
#include "Config.h"
#include "Connection.h"

// Reads transfer.json, connects, reconnects or registers, and sends all the files.
// Anything the client can't recover from ends it with a Fatal message.
int main()
{
    try
    {
        TransferInfo info = readTransferInfo(TRANSFER_INFO_PATH);
        boost::asio::io_context ioContext;
        boost::asio::ip::tcp::socket socket(ioContext);
        connectToServer(ioContext, socket, info.serverIp, info.serverPort);
        Session session = startSession(socket, info.clientName);

        size_t notVerified = 0;
        for (size_t i = 0; i < info.files.size(); i++)
        {
            if (sendFile(socket, session, info.files[i]))
            {
                std::cout << "Sent and verified: " << info.files[i] << std::endl;
            }
            else
            {
                std::cout << "Sent, but the cksums never matched: " << info.files[i] << std::endl;
                notVerified++;
            }
        }
        if (notVerified > 0)
        {
            std::cout << notVerified << " of " << info.files.size() << " files were not verified" << std::endl;
            return 1;
        }
        std::cout << "All the files were sent and verified" << std::endl;
        return 0;
    }
    catch (std::exception& error)
    {
        std::cerr << "Fatal: " << error.what() << std::endl;
        return 1;
    }
}
