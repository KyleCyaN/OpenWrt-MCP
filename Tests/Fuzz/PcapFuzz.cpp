// 抓包文件模糊测试：输入交给 OpenMemory 并生成摘要，再取第一个字节选择链路类型解析其余内容。
// SPDX-License-Identifier: GPL-3.0-only

#include "Base/Arena.h"
#include "Base/Status.h"
#include "System/PcapFile.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

namespace {
// 允许的最大输入长度
const size_t MAX_INPUT_SIZE = 262144;

// 摘要用局部内存池的块大小与总量上限
const size_t SUMMARY_CHUNK_BYTES = 65536;
const size_t SUMMARY_MAX_BYTES = 4194304;

// 摘要中最多的会话数
const size_t MAXIMUM_CONVERSATIONS = 20;

// 第一个字节可选的链路类型
const uint32_t LINK_TYPES[] = {0, 1, 12, 101, 113, 276};
const size_t LINK_TYPE_COUNT = 6;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size > MAX_INPUT_SIZE || (data == nullptr && size > 0)) {
        return 0;
    }

    // 第一段：把整个输入当作 pcap 文件读取并生成摘要
    Base::Arena arena(SUMMARY_CHUNK_BYTES, SUMMARY_MAX_BYTES);
    System::PcapReader reader;
    if (reader.OpenMemory(data, size).IsOk()) {
        System::PcapSummary summary(arena);
        const Base::Status status = System::SummarizePcap(arena, reader, MAXIMUM_CONVERSATIONS, summary);
        if (!status.IsOk() && status.code != Base::StatusCode::UNAVAILABLE) {
            abort();
        }
    }

    // 第二段：第一个字节选择链路类型，其余内容直接交给 ParsePacket
    if (size == 0) {
        return 0;
    }
    const uint32_t linkType = LINK_TYPES[static_cast<size_t>(data[0]) % LINK_TYPE_COUNT];
    System::PacketInfo info;
    System::ParsePacket(linkType, data + 1, size - 1, info);
    const char* protocolName = System::PacketProtocolName(info);
    if (protocolName == nullptr) {
        abort();
    }
    return 0;
}
