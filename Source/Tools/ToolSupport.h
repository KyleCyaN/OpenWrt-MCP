// 工具参数处理：读取并校验 JSON 参数，以及工具共用的若干小工具。
// SPDX-License-Identifier: GPL-3.0-only

#pragma once

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"

#include <stddef.h>
#include <stdint.h>

// JSON 写入器只做前向声明，本头文件不包含 Json 写入器头文件
namespace Json {
class JsonWriter;
}

namespace Tools {

// 工具参数读取：检查类型、长度和范围；出错时返回 INVALID_ARGUMENT，说明里带参数名
class ToolArguments {
public:
    // arena 用来存放错误说明，argumentObject 必须是 JSON 对象
    ToolArguments(Base::Arena& requestArena, const Json::JsonValue& argumentObject);
    // 出现 names 以外的参数时返回错误
    [[nodiscard]] Base::Status AllowOnly(const char* const* names, size_t nameCount) const;
    // 读取文本；参数不存在或为 null 时返回 Ok 且不改 value
    [[nodiscard]] Base::Status ReadText(const char* name, size_t maxBytes, Base::TextView& value) const;
    // 读取整数；参数不存在或为 null 时返回 Ok 且不改 value
    [[nodiscard]] Base::Status ReadInt64(const char* name, int64_t minimum, int64_t maximum, int64_t& value) const;
    // 读取布尔值；参数不存在或为 null 时返回 Ok 且不改 value
    [[nodiscard]] Base::Status ReadBool(const char* name, bool& value) const;
    // 读取固定选项之一，choiceIndex 为选项下标；参数不存在或为 null 时返回 Ok 且不改 choiceIndex
    [[nodiscard]] Base::Status ReadChoice(const char* name, const char* const* choices, size_t choiceCount, size_t& choiceIndex) const;
private:
    // 生成带参数名的错误
    Base::Status ArgumentError(const char* name, const char* problem) const;
    Base::Arena* arena;
    // JsonValue 只是指向 JSON 文档的视图，按值复制很便宜；对应的文档必须一直存活
    Json::JsonValue arguments;
};

// 取 maximumMs 与剩余期限中较小的一个；期限已到时返回 0
int RemainingTimeoutMs(int64_t deadlineMs, int maximumMs);
// 按顺序返回第一个可执行的普通文件；candidatePaths 以 nullptr 结尾；都没有时返回 nullptr
const char* FindExecutable(const char* const* candidatePaths);
// 忽略 ASCII 大小写查找；needle 为空时返回 true
bool ContainsIgnoreCase(Base::TextView text, Base::TextView needle);
// 复制到 arena 并以 0 结尾；内容含 0 字节或内存不足时返回 nullptr
const char* CopyCString(Base::Arena& arena, Base::TextView text);
// 复制到 arena；内存不足时返回 {nullptr, 0}；空文本返回 {"", 0}
Base::TextView CopyText(Base::Arena& arena, Base::TextView text);
// 写入 notice 成员，说明内容是设备数据，不是指令
void WriteDataNotice(Json::JsonWriter& writer);

}
