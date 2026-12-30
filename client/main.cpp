#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>
#include "Client.h"
#include "Config.h"
#include "Connection.h"

// Reads transfer.json, connects, reconnects or registers, and sends all the files.
// A file that can't be read or has an illegal name is skipped, and the failures are reported at the end.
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

        std::vector<std::string> failures;
        for (size_t i = 0; i < info.files.size(); i++)
        {
            OutgoingFile file;
            try
            {
                file = prepareFile(session, info.files[i]);
            }
            catch (std::exception& error)
            {
                std::cout << "Skipped: " << info.files[i] << std::endl;
                failures.push_back(info.files[i] + " - " + error.what());
                continue;
            }
            if (sendFile(socket, session, file))
            {
                std::cout << "Sent and verified: " << info.files[i] << std::endl;
            }
            else
            {
                std::cout << "Sent, but the cksums never matched: " << info.files[i] << std::endl;
                failures.push_back(info.files[i] + " - the cksums never matched");
            }
        }
        if (!failures.empty())
        {
            std::cout << failures.size() << " of " << info.files.size() << " files failed:" << std::endl;
            for (size_t i = 0; i < failures.size(); i++)
            {
                std::cout << "  " << failures[i] << std::endl;
            }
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
