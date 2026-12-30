// HTTP 请求头模糊测试：分块输入与一次输入的结果必须完全相同。
// SPDX-License-Identifier: GPL-3.0-only

#include "Base/Arena.h"
#include "Base/Sha256.h"
#include "Base/TextView.h"
#include "Policy/Policy.h"
#include "Transport/Http/HttpAccess.h"
#include "Transport/Http/HttpHeadParser.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

namespace {
// 允许的最大输入长度（含第一个决定块大小的字节）
const size_t MAX_INPUT_SIZE = 65536;

// 块大小范围
const size_t MIN_CHUNK_BYTES = 1;
const size_t MAX_CHUNK_BYTES = 64;

// 解析器的内存池参数：头缓冲只按请求头上限分配，总上限足够即可
const size_t PARSE_CHUNK_BYTES = 4096;
const size_t PARSE_MAX_BYTES = 65536;

// 测试配置
const char* const BIND_ADDRESS = "192.168.1.1";
const uint16_t LISTEN_PORT = 8080;

// 一次解析的结果
struct ParseOutcome {
    Transport::HeadState state;
    int errorStatus;
    size_t consumedBytes;
    Transport::HttpHead head;
};

// 由常量文本构造视图的简写
Base::TextView View(const char* text)
{
    return Base::TextView::FromCString(text);
}

// 一次输入全部数据；解析结果里的指针指向调用者的内存池
void ParseWhole(Base::Arena& arena, const uint8_t* data, size_t size, ParseOutcome& outcome)
{
    Transport::HttpHeadParser parser(arena);
    Base::TextView input;
    input.data = reinterpret_cast<const char*>(data);
    input.length = size;
    outcome.consumedBytes = 0;
    outcome.state = parser.Feed(input, outcome.consumedBytes);
    outcome.errorStatus = parser.ErrorStatus();
    outcome.head = parser.Head();
}

// 按固定块大小多次输入数据；解析结果里的指针指向调用者的内存池
void ParseChunked(Base::Arena& arena, const uint8_t* data, size_t size, size_t chunkBytes, ParseOutcome& outcome)
{
    Transport::HttpHeadParser parser(arena);
    outcome.consumedBytes = 0;
    outcome.state = Transport::HeadState::NEED_MORE;
    outcome.errorStatus = 0;
    size_t offset = 0;
    while (offset < size) {
        size_t count = size - offset;
        if (count > chunkBytes) {
            count = chunkBytes;
        }
        Base::TextView input;
        input.data = reinterpret_cast<const char*>(data + offset);
        input.length = count;
        size_t consumedBytes = 0;
        outcome.state = parser.Feed(input, consumedBytes);
        outcome.consumedBytes += consumedBytes;
        if (outcome.state != Transport::HeadState::NEED_MORE) {
            break;
        }
        // 解析器必须消耗完整个块，否则循环无法前进
        if (consumedBytes != count) {
            abort();
        }
        offset += count;
    }
    outcome.errorStatus = parser.ErrorStatus();
    outcome.head = parser.Head();
}

// 构造固定的访问检查配置
void BuildConfig(Policy::ServerConfig& config, const uint8_t digest[Base::SHA256_BYTES])
{
    memset(&config, 0, sizeof(config));
    config.enabled = true;
    config.port = LISTEN_PORT;
    config.bindAddress = View(BIND_ADDRESS);
    config.hasToken = true;
    memcpy(config.tokenHash, digest, Base::SHA256_BYTES);
    config.allowedOrigins = nullptr;
    config.allowedHosts = nullptr;
}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size > MAX_INPUT_SIZE || (data == nullptr && size > 0)) {
        return 0;
    }
    if (size < 1) {
        return 0;
    }
    // 第一个字节决定每次输入的块大小，其余作为请求
    size_t chunkBytes = static_cast<size_t>(data[0] % MAX_CHUNK_BYTES) + MIN_CHUNK_BYTES;
    const uint8_t* requestData = data + 1;
    size_t requestSize = size - 1;

    ParseOutcome wholeOutcome;
    ParseOutcome chunkOutcome;
    // 两个内存池要活到 CheckAccess 结束，解析结果指向其中的内容
    Base::Arena wholeArena(PARSE_CHUNK_BYTES, PARSE_MAX_BYTES);
    Base::Arena chunkArena(PARSE_CHUNK_BYTES, PARSE_MAX_BYTES);
    ParseWhole(wholeArena, requestData, requestSize, wholeOutcome);
    ParseChunked(chunkArena, requestData, requestSize, chunkBytes, chunkOutcome);

    // 最终状态、错误状态码、消耗的总字节数必须相同
    if (wholeOutcome.state != chunkOutcome.state) {
        abort();
    }
    if (wholeOutcome.errorStatus != chunkOutcome.errorStatus) {
        abort();
    }
    if (wholeOutcome.consumedBytes != chunkOutcome.consumedBytes) {
        abort();
    }
    if (wholeOutcome.state != Transport::HeadState::COMPLETE) {
        return 0;
    }

    // COMPLETE 时再用固定配置调用 CheckAccess，分块与一次输入的结果也必须相同
    uint8_t digest[Base::SHA256_BYTES];
    const char* token = "test-token";
    Base::Sha256 hasher;
    hasher.Update(token, strlen(token));
    hasher.Finish(digest);
    Policy::ServerConfig config;
    BuildConfig(config, digest);
    Transport::AccessResult wholeAccess = Transport::CheckAccess(config, wholeOutcome.head);
    Transport::AccessResult chunkAccess = Transport::CheckAccess(config, chunkOutcome.head);
    if (wholeAccess.httpStatus != chunkAccess.httpStatus) {
        abort();
    }
    if (wholeAccess.tokenRejected != chunkAccess.tokenRejected) {
        abort();
    }
    return 0;
}
