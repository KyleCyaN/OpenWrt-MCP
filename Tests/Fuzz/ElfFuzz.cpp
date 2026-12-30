// ELF 解析模糊测试：解析成功时检查结果里的长度与名称约束。
// SPDX-License-Identifier: GPL-3.0-only

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "System/ElfFile.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

namespace {
// 允许的最大输入长度
const size_t MAX_INPUT_SIZE = 65536;

// 解析用的内存池参数
const size_t PARSE_CHUNK_BYTES = 4096;
const size_t PARSE_MAX_BYTES = 4194304;

// 结果里文本长度与依赖库数量的上限
const size_t MAX_TEXT_BYTES = 4096;
const size_t MAX_NEEDED_LIBRARIES = 256;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size > MAX_INPUT_SIZE || (data == nullptr && size > 0)) {
        return 0;
    }
    Base::Arena arena(PARSE_CHUNK_BYTES, PARSE_MAX_BYTES);
    System::ElfSource source;
    source.fileDescriptor = -1;
    source.memory = data;
    source.size = static_cast<uint64_t>(size);

    System::ElfInfo info;
    if (!System::ReadElf(arena, source, info).IsOk()) {
        return 0;
    }

    // 文本长度与数量必须在上限内
    if (info.interpreter.length > MAX_TEXT_BYTES
        || info.sharedName.length > MAX_TEXT_BYTES
        || info.runPath.length > MAX_TEXT_BYTES
        || info.neededCount > MAX_NEEDED_LIBRARIES) {
        abort();
    }
    if (info.typeName == nullptr || info.machineName == nullptr || info.floatAbi == nullptr) {
        abort();
    }
    return 0;
}
