// JSON 写入器：把结构调用写成单行 JSON 文本，自动补逗号和冒号，不输出多余空白。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"

#include <stddef.h>
#include <stdint.h>

namespace Json {

// JSON 写入器：只保留第一个错误，出现错误后所有写入函数什么也不做
class JsonWriter {
public:
    // 输出写入 output，output 必须比 writer 活得久
    explicit JsonWriter(Base::TextBuffer& output);

    JsonWriter(const JsonWriter&) = delete;
    JsonWriter& operator=(const JsonWriter&) = delete;

    // 开始对象
    void BeginObject();

    // 结束对象
    void EndObject();

    // 开始数组
    void BeginArray();

    // 结束数组
    void EndArray();

    // 写对象成员名；name 为空指针时按空文本处理
    void Key(const char* name);

    // 写 JSON 文本值，按规则转义；value 为空视图时写入空文本
    void Text(Base::TextView value);

    // 写 JSON 有符号整数
    void Int64(int64_t value);

    // 写 JSON 无符号整数
    void Uint64(uint64_t value);

    // 写 JSON 布尔值
    void Bool(bool value);

    // 写 JSON null
    void Null();

    // 原样写入合法 JSON 的一段文本；调用者保证 validJson 是合法的单行 JSON，空文本保存错误
    void Raw(Base::TextView validJson);

    // 结束写入并返回第一个错误；还有没结束的层或什么都没写时返回 INTERNAL
    [[nodiscard]] Base::Status Finish();

private:
    // 允许的最大嵌套层数
    static const size_t MAX_DEPTH = 32;

    // 一层的状态
    struct Level { bool isObject; bool hasItem; bool keyWritten; };

    // 写值之前补逗号或冒号；结构非法时保存错误并返回 false
    bool BeforeValue();

    // 打开一层并写入左括号
    void OpenLevel(bool isObject, const char* bracket);

    // 关闭一层并写入右括号
    void CloseLevel(bool isObject, const char* bracket);

    // 直接追加文本，失败时保存错误
    void AppendText(Base::TextView value);

    // 把文本转义后加引号追加
    void AppendQuoted(Base::TextView value);

    // 保留第一个错误，后续错误忽略
    void KeepError(Base::Status status);

    // 输出缓冲，不拥有
    Base::TextBuffer* buffer;

    // 各层的状态
    Level levels[MAX_DEPTH];

    // 当前层数
    size_t depth;

    // 顶层是否已经写完
    bool rootWritten;

    // 第一个错误
    Base::Status firstError;
};

}
