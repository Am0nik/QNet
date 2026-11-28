#pragma once
#include <cstddef>

class UDPParser{
    public:
        static void parse(const unsigned char* data,std::size_t length);
};