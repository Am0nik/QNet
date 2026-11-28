#pragma once
#include <cstddef>

class TCPParser{
    public:
        static void parse(const unsigned char* data,std::size_t length);
};
