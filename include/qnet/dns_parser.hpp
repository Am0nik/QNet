#pragma once
#include <cstddef>

class DNSParser{
    public:
        static void parse(const unsigned char* data,std::size_t length);
};