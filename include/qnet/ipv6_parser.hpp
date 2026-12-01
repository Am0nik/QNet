#pragma once
#include <cstddef>

class IPv6Parser{
    public:
        static void parse(const unsigned char* data,std::size_t length);
};