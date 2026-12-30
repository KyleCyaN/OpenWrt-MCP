// 动态数组：元素存放在 Arena 中，容量按倍数增长，只接受可平凡复制的元素类型。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Status.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace Base {

namespace ArrayDetail {
// 下标越界时的统一处理：报告并中止
inline void ReportIndexOutOfRange()
{
    fprintf(stderr, "array index out of range\n");
    abort();
}
}

template <typename T> class Array {
public:
    explicit Array(Arena& requestArena);

    // 追加元素；item 可以指向本数组里的元素。内存不足时返回 UNAVAILABLE 且原有内容不变
    [[nodiscard]] Status Push(const T& item);

    // 取指定下标的元素，越界时报告并中止
    T& At(size_t index);

    // 取指定下标的元素，越界时报告并中止
    const T& At(size_t index) const;

    // 元素个数
    size_t Count() const;

private:
    static_assert(__is_trivially_copyable(T), "Array items must be trivially copyable");

    // 容量翻倍并复制旧内容；容量溢出或内存不足返回 false
    bool Grow();

    Arena* arena;
    T* items;
    size_t itemCount;
    size_t capacity;
};

template <typename T>
Array<T>::Array(Arena& requestArena)
{
    arena = &requestArena;
    items = nullptr;
    itemCount = 0;
    capacity = 0;
}

template <typename T>
Status Array<T>::Push(const T& item)
{
    // 先复制到局部变量，扩容后 item 可能指向旧内存
    T localItem = item;
    if (itemCount == capacity) {
        if (!Grow()) {
            return Status::Fail(StatusCode::UNAVAILABLE, "out of request memory");
        }
    }
    items[itemCount] = localItem;
    ++itemCount;
    return Status::Ok();
}

template <typename T>
T& Array<T>::At(size_t index)
{
    if (index >= itemCount) {
        ArrayDetail::ReportIndexOutOfRange();
    }
    return items[index];
}

template <typename T>
const T& Array<T>::At(size_t index) const
{
    if (index >= itemCount) {
        ArrayDetail::ReportIndexOutOfRange();
    }
    return items[index];
}

template <typename T>
size_t Array<T>::Count() const
{
    return itemCount;
}

template <typename T>
bool Array<T>::Grow()
{
    // 容量从 8 开始翻倍，乘法前先检查溢出
    size_t newCapacity = 0;
    if (capacity == 0) {
        newCapacity = 8;
    } else {
        if (capacity > SIZE_MAX / 2) {
            return false;
        }
        newCapacity = capacity * 2;
    }
    if (newCapacity > SIZE_MAX / sizeof(T)) {
        return false;
    }
    T* newItems = static_cast<T*>(arena->Allocate(newCapacity * sizeof(T), alignof(T)));
    if (newItems == nullptr) {
        return false;
    }
    if (itemCount > 0) {
        memcpy(newItems, items, itemCount * sizeof(T));
    }
    items = newItems;
    capacity = newCapacity;
    return true;
}

}
