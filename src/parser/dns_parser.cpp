
#include <iostream>
#include <iomanip>
#include <cstdint>
#include <string>

#include "qnet/dns_parser.hpp"

bool readName(const unsigned char* data, std::size_t length, std::size_t& offset, std::string& domain) {
    std::size_t pos = offset;
    bool jumped = false;
    int steps = 0;

    domain.clear();

    while (pos < length && steps < 128) {
        steps++;

        uint8_t labelLength = data[pos];

        if (labelLength == 0) {
            if (!jumped) {
                offset = pos + 1;
            }
            return true;
        }

        if ((labelLength & 0xC0) == 0xC0) {
            if (pos + 1 >= length) {
                return false;
            }

            std::size_t pointer = ((labelLength & 0x3F) << 8) | data[pos + 1];

            if (pointer >= length) {
                return false;
            }

            if (!jumped) {
                offset = pos + 2;
                jumped = true;
            }

            pos = pointer;
            continue;
        }

        if ((labelLength & 0xC0) != 0 || labelLength > 63 || labelLength > length - pos - 1) {
            return false;
        }

        pos++;

        if (!domain.empty()) {
            domain += '.';
        }

        for (std::size_t i = 0; i < labelLength; i++) {
            domain += static_cast<char>(data[pos + i]);
        }

        pos += labelLength;

        if (!jumped) {
            offset = pos;
        }
    }

    return false;
}

void parseRecords(const unsigned char* data, std::size_t length, std::size_t& offset, uint16_t count, const std::string& section) {
    for (int i = 0; i < count; i++) {
        std::string name;

        if (!readName(data, length, offset, name)) {
            std::cout << "DNS record name invalid!" << '\n';
            return;
        }

        if (offset > length || length - offset < 10) {
            std::cout << "DNS record invalid!" << '\n';
            return;
        }

        uint16_t type = (static_cast<uint16_t>(data[offset]) << 8) | data[offset + 1];
        uint16_t recordClass = (static_cast<uint16_t>(data[offset + 2]) << 8) | data[offset + 3];

        uint32_t ttl =
            (static_cast<uint32_t>(data[offset + 4]) << 24) |
            (static_cast<uint32_t>(data[offset + 5]) << 16) |
            (static_cast<uint32_t>(data[offset + 6]) << 8) |
            data[offset + 7];

        uint16_t dataLength = (static_cast<uint16_t>(data[offset + 8]) << 8) | data[offset + 9];

        offset += 10;

        if (dataLength > length - offset) {
            std::cout << "DNS record data invalid!" << '\n';
            return;
        }

        std::size_t end = offset + dataLength;

        std::cout << section << " Record" << '\n';
        std::cout << "Name: " << name << '\n';
        std::cout << "Type: " << type << '\n';
        std::cout << "Class: " << recordClass << '\n';
        std::cout << "TTL: " << ttl << '\n';

        if (type == 1 && dataLength == 4) {
            std::cout << "IPv4: ";

            for (int j = 0; j < 4; j++) {
                if (j > 0) {
                    std::cout << '.';
                }

                std::cout << static_cast<int>(data[offset + j]);
            }

            std::cout << '\n';
        }
        else if (type == 28 && dataLength == 16) {
            std::cout << "IPv6: ";

            for (int j = 0; j < 16; j += 2) {
                if (j > 0) {
                    std::cout << ':';
                }

                uint16_t part = (static_cast<uint16_t>(data[offset + j]) << 8) | data[offset + j + 1];

                std::cout << std::hex << part << std::dec;
            }

            std::cout << '\n';
        }
        else if (type == 2 || type == 5 || type == 12) {
            std::string target;
            std::size_t nameOffset = offset;

            if (readName(data, length, nameOffset, target) && nameOffset <= end) {
                if (type == 2) {
                    std::cout << "NS: ";
                }
                else if (type == 5) {
                    std::cout << "CNAME: ";
                }
                else {
                    std::cout << "PTR: ";
                }

                std::cout << target << '\n';
            }
        }
        else if (type == 15 && dataLength >= 3) {
            uint16_t preference = (static_cast<uint16_t>(data[offset]) << 8) | data[offset + 1];

            std::size_t nameOffset = offset + 2;
            std::string mailServer;

            if (readName(data, length, nameOffset, mailServer) && nameOffset <= end) {
                std::cout << "MX Preference: " << preference << '\n';
                std::cout << "Mail Server: " << mailServer << '\n';
            }
        }
        else if (type == 16) {
            std::cout << "TXT: ";

            std::size_t pos = offset;

            while (pos < end) {
                uint8_t textLength = data[pos++];

                if (textLength > end - pos) {
                    break;
                }

                for (int j = 0; j < textLength; j++) {
                    std::cout << static_cast<char>(data[pos + j]);
                }

                pos += textLength;
            }

            std::cout << '\n';
        }
        else if (type == 33 && dataLength >= 7) {
            uint16_t priority = (static_cast<uint16_t>(data[offset]) << 8) | data[offset + 1];
            uint16_t weight = (static_cast<uint16_t>(data[offset + 2]) << 8) | data[offset + 3];
            uint16_t port = (static_cast<uint16_t>(data[offset + 4]) << 8) | data[offset + 5];

            std::size_t nameOffset = offset + 6;
            std::string target;

            if (readName(data, length, nameOffset, target) && nameOffset <= end) {
                std::cout << "SRV Priority: " << priority << '\n';
                std::cout << "SRV Weight: " << weight << '\n';
                std::cout << "SRV Port: " << port << '\n';
                std::cout << "SRV Target: " << target << '\n';
            }
        }
        else {
            std::cout << "RDATA length: " << dataLength << '\n';
        }

        offset = end;
    }
}

void DNSParser::parse(const unsigned char* data, std::size_t length) {
    if (data == nullptr || length < 12) {
        std::cout << "DNS packet invalid!" << '\n';
        return;
    }

    uint16_t transactionID = (static_cast<uint16_t>(data[0]) << 8) | data[1];
    uint16_t flags = (static_cast<uint16_t>(data[2]) << 8) | data[3];
    uint16_t questions = (static_cast<uint16_t>(data[4]) << 8) | data[5];
    uint16_t answerRRs = (static_cast<uint16_t>(data[6]) << 8) | data[7];
    uint16_t authorityRRs = (static_cast<uint16_t>(data[8]) << 8) | data[9];
    uint16_t additionalRRs = (static_cast<uint16_t>(data[10]) << 8) | data[11];

    bool isResponse = flags & (1 << 15);
    uint16_t opcode = (flags >> 11) & 0x0F;
    uint16_t rcode = flags & 0x0F;
    bool rd = flags & (1 << 8);
    bool ra = flags & (1 << 7);

    std::cout << "DNS Datagram" << '\n';
    std::cout << "Transaction ID: " << transactionID << '\n';
    std::cout << "Flags: " << flags << '\n';
    std::cout << "Type: " << (isResponse ? "Response" : "Query") << '\n';
    std::cout << "Opcode: " << opcode << '\n';
    std::cout << "Response Code: " << rcode << '\n';
    std::cout << "Recursion Desired: " << (rd ? "Yes" : "No") << '\n';
    std::cout << "Recursion Available: " << (ra ? "Yes" : "No") << '\n';
    std::cout << "Questions: " << questions << '\n';
    std::cout << "Answer RRs: " << answerRRs << '\n';
    std::cout << "Authority RRs: " << authorityRRs << '\n';
    std::cout << "Additional RRs: " << additionalRRs << '\n';

    std::size_t offset = 12;

    for (int i = 0; i < questions; i++) {
        std::string domain;

        if (!readName(data, length, offset, domain)) {
            std::cout << "DNS question name invalid!" << '\n';
            return;
        }

        if (offset > length || length - offset < 4) {
            std::cout << "DNS question invalid!" << '\n';
            return;
        }

        uint16_t qtype = (static_cast<uint16_t>(data[offset]) << 8) | data[offset + 1];
        uint16_t qclass = (static_cast<uint16_t>(data[offset + 2]) << 8) | data[offset + 3];

        offset += 4;

        std::cout << "Domain: " << domain << '\n';
        std::cout << "Query Type: ";

        if (qtype == 1) {
            std::cout << "A (IPv4)";
        }
        else if (qtype == 28) {
            std::cout << "AAAA (IPv6)";
        }
        else if (qtype == 5) {
            std::cout << "CNAME";
        }
        else if (qtype == 15) {
            std::cout << "MX";
        }
        else if (qtype == 12) {
            std::cout << "PTR";
        }
        else if (qtype == 65) {
            std::cout << "HTTPS";
        }
        else {
            std::cout << qtype;
        }

        std::cout << '\n';
        std::cout << "Query Class: " << qclass << '\n';
    }

    parseRecords(data, length, offset, answerRRs, "Answer");
    parseRecords(data, length, offset, authorityRRs, "Authority");
    parseRecords(data, length, offset, additionalRRs, "Additional");
}
