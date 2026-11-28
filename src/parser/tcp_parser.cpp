#include <iostream>
#include <iomanip>
#include <cstdint>

#include "qnet/tcp_parser.hpp"

void TCPParser::parse(const unsigned char* data,std::size_t length){
    if(length < 20 || data == nullptr){
        std::cout << "Invalid TCP packet!"<<'\n';
        return;
    }
    // 4500 - 2 bytes | 45 - 1 bytes(8bits) | 4 - 4bits
    /* examle 4500002d1c4640004006b1e6c0a8010ac0a80114(ip header)  
    d431 (source port) | 
    0050 (destination port) | 
    0000 0001 (sequence number) | 
    0000 0000 (acknowlegment number) | 
    5 (data offset) | 
    018 (reserved and flags) |
    faf0 (window size) |
    7c2a (checksum) |
    0000 (urgent pointer) |
    48656c6c6f (optional data)
    */
    uint16_t sourcePort =(static_cast<uint16_t>(data[0]) << 8) | data[1];

    uint16_t destinationPort = (static_cast<uint16_t>(data[2])<<8) | data[3];

    uint32_t sequenceNumber = (static_cast<uint32_t>(data[4])<<24) |
        (static_cast<uint32_t>(data[5])<<16) |
        (static_cast<uint32_t>(data[6])<<8) |
        (static_cast<uint32_t>(data[7]));

    uint32_t acknowledgmentNumber = (static_cast<uint32_t>(data[8])<<24) |
        (static_cast<uint32_t>(data[9])<<16) |
        (static_cast<uint32_t>(data[10])<<8) |
        (static_cast<uint32_t>(data[11]));

    uint8_t headerLength = (data[12] >> 4)*4;
    uint8_t flags = data[13];

    uint16_t windowSize = (static_cast<uint16_t>(data[14]) << 8) | data[15];
    uint16_t checkSum = (static_cast<uint16_t>(data[16]) << 8) | data[17];
    uint16_t urgentPointer = (static_cast<uint16_t>(data[18]) << 8) | data[19];

    if (headerLength < 20 || headerLength > length){
        std::cout << "Invalid TCP header"<<'\n';
        return;
    }

    std::cout << "TCP segment" <<'\n';
    std::cout << "Source port: " << sourcePort <<'\n';
    std::cout << "Destination port: " << destinationPort <<'\n';
    std::cout << "Sequence number: " << sequenceNumber <<'\n';
    std::cout << "Acknowlegment number " << acknowledgmentNumber <<'\n';
    std::cout << "Header length: " << static_cast<int>(headerLength) << " bytes\n";
    std::cout << "Window size: " << windowSize <<'\n';
    std::cout << "Checksum: " << checkSum <<'\n';
    std::cout << "Urgent pointer: " << urgentPointer <<'\n';

    std::cout << "Flags: ";
    if (flags & 0x02) std::cout << "SYN ";
    if (flags & 0x10) std::cout << "ACK ";
    if (flags & 0x01) std::cout << "FIN ";
    if (flags & 0x04) std::cout << "RST ";
    if (flags & 0x08) std::cout << "PSH ";
    if (flags & 0x20) std::cout << "URG ";
    if (flags & 0x40) std::cout << "ECE ";
    if (flags & 0x80) std::cout << "CWR ";
    if (data[12] & 0x01) std::cout << "NS ";

    std::cout <<'\n';
}