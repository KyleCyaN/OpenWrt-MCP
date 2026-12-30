// 内存池：按块向系统申请内存，块内按地址对齐分配，Reset 时整体回收。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <stddef.h>

namespace Base {

class Arena {
public:
    Arena(size_t chunkBytes, size_t maxBytes);
    ~Arena();
    Arena(const Arena&) = delete;
    Arena& operator=(const Arena&) = delete;

    // 分配一块对齐的内存；无法满足时返回 nullptr
    void* Allocate(size_t size, size_t alignment);

    // 回收除一个普通块以外的全部内存
    void Reset();

    // 已分配出去的字节总数
    size_t UsedBytes() const;

    // 是否已判定为内存耗尽
    bool IsExhausted() const;

private:
    // 内存块：块头后面紧跟数据区
    struct Chunk { Chunk* next; size_t capacity; size_t used; };

    // 尝试在当前块内分配
    void* AllocateFromChunk(Chunk* chunk, size_t size, size_t alignment);

    // 申请一个新块，失败返回 nullptr
    Chunk* AddChunk(size_t capacity);

    Chunk* firstChunk;
    size_t normalChunkBytes;
    size_t maxTotalBytes;
    size_t totalCapacity;
    size_t usedBytes;
    bool exhausted;
};

}
