// 运行时支撑：提供不使用标准库头文件的放置形式 operator new。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <stddef.h>

// 放置形式 operator new：返回传入的地址，不做任何分配
inline void* operator new(size_t, void* place) noexcept
{
    return place;
}

// 与放置形式 operator new 配对的 operator delete：什么也不做
inline void operator delete(void*, void*) noexcept
{
}
