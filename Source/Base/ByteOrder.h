// 字节序读取：逐字节移位组合，不依赖本机字节序。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <stdint.h>

namespace Base {

// 按小端读取 2 字节
uint16_t LoadLe16(const uint8_t* source);

// 按小端读取 4 字节
uint32_t LoadLe32(const uint8_t* source);

// 按小端读取 8 字节
uint64_t LoadLe64(const uint8_t* source);

// 按大端读取 2 字节
uint16_t LoadBe16(const uint8_t* source);

// 按大端读取 4 字节
uint32_t LoadBe32(const uint8_t* source);

// 按大端读取 8 字节
uint64_t LoadBe64(const uint8_t* source);

}
