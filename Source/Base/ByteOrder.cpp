// 字节序读取实现：全部用移位和按位或组合，不做指针类型转换。
// SPDX-License-Identifier: GPL-3.0-only

#include "Base/ByteOrder.h"

namespace Base {

uint16_t LoadLe16(const uint8_t* source)
{
    return static_cast<uint16_t>(
        static_cast<uint16_t>(source[0])
        | static_cast<uint16_t>(static_cast<uint16_t>(source[1]) << 8));
}

uint32_t LoadLe32(const uint8_t* source)
{
    return static_cast<uint32_t>(source[0])
        | (static_cast<uint32_t>(source[1]) << 8)
        | (static_cast<uint32_t>(source[2]) << 16)
        | (static_cast<uint32_t>(source[3]) << 24);
}

uint64_t LoadLe64(const uint8_t* source)
{
    return static_cast<uint64_t>(source[0])
        | (static_cast<uint64_t>(source[1]) << 8)
        | (static_cast<uint64_t>(source[2]) << 16)
        | (static_cast<uint64_t>(source[3]) << 24)
        | (static_cast<uint64_t>(source[4]) << 32)
        | (static_cast<uint64_t>(source[5]) << 40)
        | (static_cast<uint64_t>(source[6]) << 48)
        | (static_cast<uint64_t>(source[7]) << 56);
}

uint16_t LoadBe16(const uint8_t* source)
{
    return static_cast<uint16_t>(
        static_cast<uint16_t>(static_cast<uint16_t>(source[0]) << 8)
        | static_cast<uint16_t>(source[1]));
}

uint32_t LoadBe32(const uint8_t* source)
{
    return (static_cast<uint32_t>(source[0]) << 24)
        | (static_cast<uint32_t>(source[1]) << 16)
        | (static_cast<uint32_t>(source[2]) << 8)
        | static_cast<uint32_t>(source[3]);
}

uint64_t LoadBe64(const uint8_t* source)
{
    return (static_cast<uint64_t>(source[0]) << 56)
        | (static_cast<uint64_t>(source[1]) << 48)
        | (static_cast<uint64_t>(source[2]) << 40)
        | (static_cast<uint64_t>(source[3]) << 32)
        | (static_cast<uint64_t>(source[4]) << 24)
        | (static_cast<uint64_t>(source[5]) << 16)
        | (static_cast<uint64_t>(source[6]) << 8)
        | static_cast<uint64_t>(source[7]);
}

}
