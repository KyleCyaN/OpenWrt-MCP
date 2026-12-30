// JSON 值：对 json-c 节点树的只读视图，解析由 JsonDocument 负责。
// SPDX-License-Identifier: GPL-3.0-only
// 注意：JsonValue 不拥有内存，只在对应的 JsonDocument 存活且没有再次 Parse 时有效。
#pragma once

#include "Base/Status.h"
#include "Base/TextView.h"

#include <stddef.h>
#include <stdint.h>

namespace Json {

// JSON 值的类型；NONE 表示 JSON 的 null
enum class JsonType { NONE, BOOLEAN, INTEGER, NUMBER, TEXT, ARRAY, OBJECT };

class JsonWriter;

// JSON 值视图：不拥有内存，只在对应的 JsonDocument 存活且没有再次 Parse 时有效
class JsonValue {
public:
    // 构造一个表示 JSON null 的视图
    JsonValue();

    // 值的类型
    JsonType Type() const;

    // 取文本值；类型不是文本时返回 false 且不改输出参数
    bool GetText(Base::TextView& value) const;

    // 取整数；类型不是整数或超出 int64 范围时返回 false 且不改输出参数
    bool GetInt64(int64_t& value) const;

    // 取布尔值；类型不是布尔时返回 false 且不改输出参数
    bool GetBool(bool& value) const;

    // 取对象成员；不是对象或成员不存在时返回 false，成员值为 null 时返回 true
    bool FindMember(const char* name, JsonValue& value) const;

    // 数组元素个数；不是数组时返回 0
    size_t ItemCount() const;

    // 取数组元素；越界或不是数组时返回 false
    bool ItemAt(size_t index, JsonValue& value) const;

    // 按类型递归写入 writer；写入错误由 writer 自己保存
    [[nodiscard]] Base::Status WriteTo(JsonWriter& writer) const;

private:
    friend class JsonDocument;
    friend class JsonMemberCursor;

    // 由 json-c 节点构造视图；jsonNode 为空表示 JSON null
    explicit JsonValue(void* jsonNode);

    // 实际的节点指针，类型为 json_object*，空指针表示 JSON null
    void* node;
};

// JSON 文档：拥有解析得到的节点树，析构或再次 Parse 时释放
class JsonDocument {
public:
    JsonDocument();
    ~JsonDocument();

    JsonDocument(const JsonDocument&) = delete;
    JsonDocument& operator=(const JsonDocument&) = delete;

    // 解析 JSON 文本；先释放上一次的结果，失败时根为 null
    [[nodiscard]] Base::Status Parse(Base::TextView text);

    // 取根值视图
    JsonValue Root() const;

private:
    // 解析得到的根节点，类型为 json_object*，空指针表示 JSON null 或尚未解析
    void* root;
};

// 对象成员游标：按插入顺序逐个取出成员；object 不是对象时一个也取不到。
// 只在对应的 JsonDocument 存活且没有再次 Parse 时有效。
class JsonMemberCursor {
public:
    explicit JsonMemberCursor(const JsonValue& object);
    // 取下一个成员；name 指向文档内的文本，后面总有一个 0 字节；没有更多成员时返回 false
    bool Next(Base::TextView& name, JsonValue& value);
private:
    void* entry;
};

}
