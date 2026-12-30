// DNS 模糊测试：固定查询 example.com，输入作为回答交给 ParseDnsReply。
// SPDX-License-Identifier: GPL-3.0-only

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Platform/DnsClient.h"

#include <stddef.h>
#include <stdint.h>

namespace {
// 允许的最大输入长度
const size_t MAX_INPUT_SIZE = 65536;

// 解析器的内存池参数
const size_t PARSE_CHUNK_BYTES = 4096;
const size_t PARSE_MAX_BYTES = 1048576;

// 查询缓冲长度
const size_t QUERY_BUFFER_BYTES = 512;

// 固定查询的名字
const char* const QUERY_NAME = "example.com";
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size > MAX_INPUT_SIZE || (data == nullptr && size > 0)) {
        return 0;
    }
    // 编号取输入的前两个字节，不足时补 0
    const uint16_t transactionId = static_cast<uint16_t>((size > 0 ? static_cast<uint16_t>(data[0]) : 0) << 8) |
        (size > 1 ? static_cast<uint16_t>(data[1]) : 0);
    unsigned char query[QUERY_BUFFER_BYTES];
    size_t queryLength = 0;
    const Base::Status buildStatus = Platform::BuildDnsQuery(transactionId, Base::TextView::FromCString(QUERY_NAME),
        Platform::DnsRecordType::A, query, sizeof(query), queryLength);
    if (!buildStatus.IsOk()) {
        return 0;
    }
    Base::Arena arena(PARSE_CHUNK_BYTES, PARSE_MAX_BYTES);
    Platform::DnsReply reply(arena);
    bool truncated = false;
    (void)Platform::ParseDnsReply(arena, query, queryLength, data, size, truncated, reply);
    return 0;
}
