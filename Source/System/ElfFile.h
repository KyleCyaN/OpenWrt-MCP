// ELF 文件解析：读出文件头与段、动态段和节头里的关键信息，不依赖 libelf。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextView.h"

#include <stddef.h>
#include <stdint.h>

namespace System {

// ELF 数据来源：memory 不为空时从内存读，否则从 fileDescriptor 读；size 为总长度
struct ElfSource {
    int fileDescriptor;
    const unsigned char* memory;
    uint64_t size;
};

// 解析结果；没有的文本长度为 0，指针都指向 arena 或常量
struct ElfInfo {
    bool is64Bit;
    bool isLittleEndian;
    uint16_t fileType;
    uint16_t machine;
    uint32_t flags;
    const char* typeName;
    const char* machineName;
    const char* floatAbi;
    bool isDynamic;
    bool hasSymbols;
    bool hasDebugInfo;
    Base::TextView interpreter;
    Base::TextView sharedName;
    Base::TextView runPath;
    const Base::TextView* neededLibraries;
    size_t neededCount;
    bool isIncomplete;
};

// 解析 ELF；不是 ELF 返回 INVALID_ARGUMENT，文件头损坏返回 INVALID_ARGUMENT；
// 后面的部分损坏时返回 Ok 并把 isIncomplete 设为 true
[[nodiscard]] Base::Status ReadElf(Base::Arena& arena, const ElfSource& source, ElfInfo& info);

}
