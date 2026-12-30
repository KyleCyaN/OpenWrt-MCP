// 运行时支撑：用 malloc 与 free 实现全局分配函数，并处理纯虚函数调用。
// SPDX-License-Identifier: GPL-3.0-only

#include "Base/Runtime.h"

#include <stdio.h>
#include <stdlib.h>

namespace {
// 分配一块内存；大小为 0 时按 1 分配，失败时报告并中止
void* AllocateOrAbort(size_t size)
{
    if (size == 0) {
        size = 1;
    }
    void* memory = malloc(size);
    if (memory == nullptr) {
        fprintf(stderr, "out of memory\n");
        abort();
    }
    return memory;
}
}

void* operator new(size_t size)
{
    return AllocateOrAbort(size);
}

void* operator new[](size_t size)
{
    return AllocateOrAbort(size);
}

void operator delete(void* pointer) noexcept
{
    free(pointer);
}

void operator delete[](void* pointer) noexcept
{
    free(pointer);
}

void operator delete(void* pointer, size_t) noexcept
{
    free(pointer);
}

void operator delete[](void* pointer, size_t) noexcept
{
    free(pointer);
}

// 纯虚函数调用的兜底：报告并中止
extern "C" void __cxa_pure_virtual()
{
    fprintf(stderr, "pure virtual call\n");
    abort();
}
