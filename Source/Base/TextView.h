// 文本视图：指向外部内存的只读文本片段，不拥有内容。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace Base {

struct TextView {
    // data 可以为 nullptr，此时 length 必须为 0
    const char* data;
    size_t length;

    // 由以 0 结尾的文本构造视图，空指针得到空视图
    static TextView FromCString(const char* text);

    // 内容是否完全相同
    bool Equals(TextView other) const;

    // 忽略 ASCII 字母大小写后是否相同
    bool EqualsIgnoreCase(TextView other) const;

    // 是否以 prefix 开头
    bool StartsWith(TextView prefix) const;

    // 是否以 suffix 结尾
    bool EndsWith(TextView suffix) const;

    // 查找第一处 needle，找到时写入位置并返回 true；找不到不改 position
    bool Find(TextView needle, size_t& position) const;

    // 取子视图，越界部分自动截断
    TextView Slice(size_t start, size_t count) const;

    // 去掉两端的空格、制表符、回车、换行
    TextView Trim() const;

    // 解析十进制有符号整数，只允许开头一个减号
    bool ParseInt64(int64_t& value) const;

    // 解析十进制无符号整数
    bool ParseUint64(uint64_t& value) const;
};

}
