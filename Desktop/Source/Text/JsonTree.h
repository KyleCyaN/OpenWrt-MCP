// JSON 树形解析器：将 JSON 文本解析为只读节点树，文本存放在输入视图或内存池中。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextView.h"

#include <stdint.h>

namespace Text {

// 节点类型；NONE 表示 JSON 的 null
enum class NodeType { NONE, BOOLEAN, NUMBER, TEXT, ARRAY, OBJECT };

// JSON 节点：raw 指向输入文本里的原文，其余文本在内存池或输入文本里
struct JsonNode {
    NodeType type;
    // 这个值在输入里的原文，不含两端空白
    Base::TextView raw;
    // 作为对象成员时的名字：rawName 是带引号的原文，name 是解码后的内容
    Base::TextView rawName;
    Base::TextView name;
    // TEXT 解码后的内容
    Base::TextView text;
    // BOOLEAN 的值
    bool boolean;
    // 对象或数组的第一个子节点
    const JsonNode* firstChild;
    // 同一层的下一个节点
    const JsonNode* next;

    // 按解码后的名字找对象成员；同名时取最后一个；不是对象或没有时返回 nullptr
    const JsonNode* Find(const char* memberName) const;

    // 取整数：只接受 -?数字、没有小数和指数、在 int64 范围内
    bool GetInt64(int64_t& value) const;
};

// 解析一个 JSON 值，前后只允许空白；text 必须比结果活得久
[[nodiscard]] Base::Status ParseJson(Base::Arena& arena, Base::TextView text, const JsonNode*& root);

}
