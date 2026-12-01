#include <iostream>
#include <iomanip>
#include <cstdint>

#include "qnet/ipv6_parser.hpp"
#include "qnet/tcp_parser.hpp"
#include "qnet/udp_parser.hpp"

void IPv6Parser::parse(const unsigned char* data,std::size_t length){
    if(data == nullptr || length<40){
        std::cout << "Invalid Ipv6 packet" <<'\n';
        return;
    }

    uint8_t version =data[0] >>4;
    uint16_t payloadLength =
    (static_cast<uint16_t>(data[4]) << 8) | data[5];
    if(version != 6){
        std::cout << "Invalid IPv6 header" <<'\n';
        return;
    }

    std::size_t totalLength = 40 + payloadLength;

    if(totalLength > length){
        std::cout << "Invalid IPv6 packet length";
        return;
    }

    uint8_t hopLimit = data[7];
    uint8_t nextHeader = data[6];

    std::cout << std::hex << std::setfill('0');

    std::cout << "IPv6 Packet\n";
    std::cout << "Source IP: ";

    for (int i = 8; i < 24; i += 2) {
        if (i > 8) std::cout << ':';

        uint16_t part = (static_cast<uint16_t>(data[i]) << 8) | data[i + 1];
        std::cout << std::setw(4) << part;
    }

    std::cout << "\nDestination IP: ";

    for (int i = 24; i < 40; i += 2) {
        if (i > 24) std::cout << ':';

        uint16_t part = (static_cast<uint16_t>(data[i]) << 8) | data[i + 1];
        std::cout << std::setw(4) << part;
    }

    std::cout << std::dec;

    std::cout << "\nVersion: " << static_cast<int>(version);
    std::cout << "\nPayload length: " << payloadLength;
    std::cout << "\nTotal length: " << totalLength;
    std::cout << "\nHop Limit: " << static_cast<int>(hopLimit);

    std::cout << "\nNext Header: " << static_cast<int>(nextHeader);

    if(nextHeader == 6){
        std::cout << "\nTCP\n";
        TCPParser::parse(data+40,payloadLength);
    }
    else if(nextHeader == 17){
        std::cout << "\nUDP\n";
        UDPParser::parse(data+40,payloadLength);
    }
    else if(nextHeader == 58){
        std::cout << "\nICMPv6\n";
    }
    else{
        std::cout << "\nOther (" <<static_cast<int>(nextHeader)<< ")\n";
    }
}