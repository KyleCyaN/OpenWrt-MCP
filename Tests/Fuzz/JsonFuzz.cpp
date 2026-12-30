// JSON 模糊测试：解析成功就写回单行文本，再解析一次，验证往返稳定。
// SPDX-License-Identifier: GPL-3.0-only

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

namespace {
// 允许的最大输入长度
const size_t MAX_INPUT_SIZE = 65536;

// 输出缓冲的上限
const size_t OUTPUT_LIMIT = 1048576;

// 输出缓冲的内存池参数
const size_t OUTPUT_CHUNK_BYTES = 4096;
const size_t OUTPUT_MAX_BYTES = 2 * OUTPUT_LIMIT;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size > MAX_INPUT_SIZE || (data == nullptr && size > 0)) {
        return 0;
    }
    Base::TextView input;
    input.data = reinterpret_cast<const char*>(data);
    input.length = size;

    Json::JsonDocument document;
    if (!document.Parse(input).IsOk()) {
        return 0;
    }

    Base::Arena arena(OUTPUT_CHUNK_BYTES, OUTPUT_MAX_BYTES);
    Base::TextBuffer buffer(arena, OUTPUT_LIMIT);
    Json::JsonWriter writer(buffer);
    if (!document.Root().WriteTo(writer).IsOk()) {
        abort();
    }
    const Base::Status status = writer.Finish();
    if (!status.IsOk()) {
        if (status.code == Base::StatusCode::TOO_LARGE
            || status.code == Base::StatusCode::UNAVAILABLE) {
            return 0;
        }
        abort();
    }
    const Base::TextView output = buffer.View();
    // 输出必须是单行 JSON
    for (size_t index = 0; index < output.length; ++index) {
        if (output.data[index] == '\n') {
            abort();
        }
    }
    Json::JsonDocument secondDocument;
    if (!secondDocument.Parse(output).IsOk()) {
        abort();
    }
    return 0;
}
