#include <iostream>
#include <iomanip>
#include <cstdint>

#include "qnet/udp_parser.hpp"
#include "qnet/dns_parser.hpp"

void UDPParser::parse(const unsigned char* data,std::size_t length){
    if(data == nullptr || length < 8){
        std::cout << "UDP packet invalid!" << '\n';
        return;
    }

    uint16_t sourcePort = (static_cast<uint16_t>(data[0]) << 8) | data[1];
    uint16_t destinationPort = (static_cast<uint16_t>(data[2]) << 8) | data[3];

    uint16_t headerLength = (static_cast<uint16_t>(data[4]) << 8) | data[5];
    uint16_t checkSum = (static_cast<uint16_t>(data[6]) << 8) | data[7];
    
    if (headerLength < 8 || headerLength > length){
        std::cout << "UDP packet invalid!" << '\n';
        return;
    }

    if (sourcePort == 53 || destinationPort == 53) {
        DNSParser::parse(data + 8, headerLength - 8);
    }

    std::cout << "UDP Datagram" << '\n';
    std::cout << "Source port: " << sourcePort << '\n';
    std::cout << "Destination port: " << destinationPort << '\n';
    std::cout << "Length: " << headerLength << '\n';
    std::cout << "Checksum: " << checkSum << '\n';
    std::cout << "Payload length: " << headerLength - 8 << '\n';
}