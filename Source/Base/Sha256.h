// SHA-256：按 FIPS 180-4 实现，并附带十六进制输出与常量时间比较。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Status.h"
#include "Base/TextBuffer.h"

#include <stddef.h>
#include <stdint.h>

namespace Base {

// 摘要字节数
static const size_t SHA256_BYTES = 32;

class Sha256 {
public:
    Sha256();

    // 追加待摘要的数据；length 为 0 时直接返回，data 可以为空指针
    void Update(const void* data, size_t length);

    // 输出摘要，只能调用一次，digest 大小为 SHA256_BYTES
    void Finish(uint8_t digest[SHA256_BYTES]);

private:
    // 处理一个 64 字节分组
    void ProcessBlock(const uint8_t* block);

    uint32_t state[8];
    uint8_t pending[64];
    size_t pendingLength;
    uint64_t totalBytes;
};

// 把摘要按小写十六进制追加到输出缓冲
[[nodiscard]] Status AppendHex(TextBuffer& output, const uint8_t* data, size_t length);

// 比较两段等长数据是否相同，耗时与内容无关
bool ConstantTimeEquals(const uint8_t* left, const uint8_t* right, size_t length);

}
