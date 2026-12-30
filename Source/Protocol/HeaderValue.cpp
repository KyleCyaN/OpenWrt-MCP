// 请求头取值解码实现：只识别区分大小写的 "=?base64?" 前缀与 "?=" 后缀，按标准字母表严格解码。
// SPDX-License-Identifier: GPL-3.0-only

#include "Protocol/HeaderValue.h"

namespace Protocol {

namespace {
// 编码前缀与后缀；前缀长度 9 加后缀长度 2 等于最小总长 11
const char BASE64_PREFIX[] = "=?base64?";
const char BASE64_SUFFIX[] = "?=";

// 前缀与后缀的长度
const size_t BASE64_PREFIX_LENGTH = 9;
const size_t BASE64_SUFFIX_LENGTH = 2;

// 解码失败的英文说明
const char* const INVALID_BASE64_MESSAGE = "invalid base64 header value";

// 把标准字母表中的一个字符换算成 0 到 63 的数值，非法字符返回 -1
int Base64Digit(char character)
{
    if (character >= 'A' && character <= 'Z') {
        return character - 'A';
    }
    if (character >= 'a' && character <= 'z') {
        return character - 'a' + 26;
    }
    if (character >= '0' && character <= '9') {
        return character - '0' + 52;
    }
    if (character == '+') {
        return 62;
    }
    if (character == '/') {
        return 63;
    }
    return -1;
}

// 构造解码失败的统一结果
Base::Status InvalidBase64()
{
    return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_BASE64_MESSAGE);
}

// 构造一个指向 Arena 内文本的视图
Base::TextView MakeView(char* data, size_t length)
{
    Base::TextView view;
    view.data = data;
    view.length = length;
    return view;
}
}

Base::Status DecodeHeaderValue(Base::Arena& arena, Base::TextView headerValue, Base::TextView& decodedValue)
{
    const Base::TextView prefix = Base::TextView::FromCString(BASE64_PREFIX);
    const Base::TextView suffix = Base::TextView::FromCString(BASE64_SUFFIX);
    // 只有前缀、后缀都匹配且总长不小于 11 时才按 Base64 处理
    if (headerValue.length < BASE64_PREFIX_LENGTH + BASE64_SUFFIX_LENGTH
        || !headerValue.StartsWith(prefix)
        || !headerValue.EndsWith(suffix)) {
        decodedValue = headerValue;
        return Base::Status::Ok();
    }

    // 中间部分，长度已经保证不会出现负值
    const Base::TextView payload = headerValue.Slice(
        BASE64_PREFIX_LENGTH, headerValue.length - BASE64_PREFIX_LENGTH - BASE64_SUFFIX_LENGTH);
    if ((payload.length % 4) != 0) {
        return InvalidBase64();
    }

    // 中间部分为空时得到空文本，不分配内存
    if (payload.length == 0) {
        decodedValue.data = headerValue.data + BASE64_PREFIX_LENGTH;
        decodedValue.length = 0;
        return Base::Status::Ok();
    }

    // 补齐符最多两个，且只能出现在最后
    size_t paddingCount = 0;
    while (paddingCount < payload.length && payload.data[payload.length - 1 - paddingCount] == '=') {
        ++paddingCount;
    }
    if (paddingCount > 2) {
        return InvalidBase64();
    }

    // 每 4 个字符解出 3 字节，补齐符对应的字节不输出
    const size_t outputLength = (payload.length / 4) * 3 - paddingCount;
    char* decodedData = static_cast<char*>(arena.Allocate(outputLength, 1));
    if (decodedData == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");
    }

    size_t outputIndex = 0;
    for (size_t groupStart = 0; groupStart < payload.length; groupStart += 4) {
        const bool isLastGroup = groupStart + 4 == payload.length;
        const size_t groupPadding = isLastGroup ? paddingCount : 0;
        // 先把 4 个字符都换算成 6 位数值，补齐符位置先补 0 占位
        uint32_t groupValue = 0;
        for (size_t index = 0; index < 4; ++index) {
            uint32_t digitValue = 0;
            if (index >= 4 - groupPadding) {
                digitValue = 0;
            } else {
                const int digit = Base64Digit(payload.data[groupStart + index]);
                if (digit < 0) {
                    return InvalidBase64();
                }
                digitValue = static_cast<uint32_t>(digit);
            }
            groupValue = (groupValue << 6) | digitValue;
        }
        // 补齐时多余的低位必须为 0：补齐 1 个看第 0 到 7 位，补齐 2 个看第 0 到 15 位
        if (groupPadding == 1 && (groupValue & 0x0000FFu) != 0) {
            return InvalidBase64();
        }
        if (groupPadding == 2 && (groupValue & 0x00FFFFu) != 0) {
            return InvalidBase64();
        }
        const size_t groupOutputLength = 3 - groupPadding;
        for (size_t index = 0; index < groupOutputLength; ++index) {
            const uint32_t shift = 16u - static_cast<uint32_t>(index) * 8u;
            decodedData[outputIndex] = static_cast<char>((groupValue >> shift) & 0xFFu);
            ++outputIndex;
        }
    }

    decodedValue = MakeView(decodedData, outputLength);
    return Base::Status::Ok();
}

}
