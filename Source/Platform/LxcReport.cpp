// LXC 容器列表解析实现。
// SPDX-License-Identifier: GPL-3.0-only

#include "Platform/LxcReport.h"

#include "Json/JsonValue.h"

#include <stddef.h>
#include <string.h>

namespace Platform {

namespace {

// 复制文本到 arena；空文本返回空视图，内存不足返回 {nullptr, 0}
Base::TextView CopyText(Base::Arena& arena, Base::TextView source)
{
    if (source.length == 0) {
        return Base::TextView{"", 0};
    }
    char* copy = static_cast<char*>(arena.Allocate(source.length, 1));
    if (copy == nullptr) {
        return Base::TextView{nullptr, 0};
    }
    memcpy(copy, source.data, source.length);
    return Base::TextView{copy, source.length};
}

// 复制文本到 arena 并把 ASCII 大写字母转为小写
Base::TextView CopyLowerText(Base::Arena& arena, Base::TextView source)
{
    if (source.length == 0) {
        return Base::TextView{"", 0};
    }
    char* copy = static_cast<char*>(arena.Allocate(source.length, 1));
    if (copy == nullptr) {
        return Base::TextView{nullptr, 0};
    }
    for (size_t index = 0; index < source.length; ++index) {
        char ch = source.data[index];
        if (ch >= 'A' && ch <= 'Z') {
            ch = static_cast<char>(ch - 'A' + 'a');
        }
        copy[index] = ch;
    }
    return Base::TextView{copy, source.length};
}

// 按字典序比较两个文本视图
int CompareTextView(Base::TextView left, Base::TextView right)
{
    const size_t minLength = left.length < right.length ? left.length : right.length;
    if (minLength > 0) {
        const int result = memcmp(left.data, right.data, minLength);
        if (result != 0) {
            return result;
        }
    }
    if (left.length < right.length) {
        return -1;
    }
    if (left.length > right.length) {
        return 1;
    }
    return 0;
}

}

Base::Status ParseLxcList(Base::Arena& arena, Base::TextView replyJson, Base::Array<LxcContainer>& containers)
{
    Json::JsonDocument document;
    const Base::Status parseStatus = document.Parse(replyJson);
    if (!parseStatus.IsOk()) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, "invalid lxc list json");
    }

    const Json::JsonValue root = document.Root();
    if (root.Type() != Json::JsonType::OBJECT) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, "lxc list reply is not an object");
    }

    Json::JsonMemberCursor cursor(root);
    Base::TextView nameView{nullptr, 0};
    Json::JsonValue value;
    while (cursor.Next(nameView, value)) {
        Base::TextView stateView{nullptr, 0};
        if (!value.GetText(stateView)) {
            continue;
        }

        const Base::TextView copiedName = CopyText(arena, nameView);
        if (nameView.length > 0 && copiedName.data == nullptr) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
        }
        const Base::TextView lowerState = CopyLowerText(arena, stateView);
        if (stateView.length > 0 && lowerState.data == nullptr) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
        }

        const LxcContainer item = {copiedName, lowerState};
        const Base::Status pushStatus = containers.Push(item);
        if (!pushStatus.IsOk()) {
            return pushStatus;
        }
    }

    // 按名字升序排列
    const size_t count = containers.Count();
    for (size_t outer = 1; outer < count; ++outer) {
        const LxcContainer current = containers.At(outer);
        size_t position = outer;
        while (position > 0 && CompareTextView(containers.At(position - 1).name, current.name) > 0) {
            containers.At(position) = containers.At(position - 1);
            --position;
        }
        containers.At(position) = current;
    }

    return Base::Status::Ok();
}

}
