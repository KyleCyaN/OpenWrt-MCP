// 文本键映射：按插入顺序线性查找，键只保存视图，不复制键的内容。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Array.h"
#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextView.h"

#include <stddef.h>

namespace Base {

// 调用者必须保证 Set 传入的键所指向的内存一直有效，映射不拥有键的内容。
template <typename T> class TextMap {
public:
    explicit TextMap(Arena& requestArena);

    // 设置键值；键已存在时覆盖值，否则追加到末尾
    [[nodiscard]] Status Set(TextView key, const T& value);

    // 查找键对应的值，找不到返回 nullptr
    const T* Find(TextView key) const;

    // 键值对个数
    size_t Count() const;

private:
    // 一条键值记录
    struct Entry { TextView key; T value; };

    Array<Entry> entries;
};

template <typename T>
TextMap<T>::TextMap(Arena& requestArena)
    : entries(requestArena)
{
}

template <typename T>
Status TextMap<T>::Set(TextView key, const T& value)
{
    size_t entryCount = entries.Count();
    for (size_t index = 0; index < entryCount; ++index) {
        if (entries.At(index).key.Equals(key)) {
            entries.At(index).value = value;
            return Status::Ok();
        }
    }
    Entry newEntry;
    newEntry.key = key;
    newEntry.value = value;
    return entries.Push(newEntry);
}

template <typename T>
const T* TextMap<T>::Find(TextView key) const
{
    size_t entryCount = entries.Count();
    for (size_t index = 0; index < entryCount; ++index) {
        const Entry& entry = entries.At(index);
        if (entry.key.Equals(key)) {
            return &entry.value;
        }
    }
    return nullptr;
}

template <typename T>
size_t TextMap<T>::Count() const
{
    return entries.Count();
}

}
