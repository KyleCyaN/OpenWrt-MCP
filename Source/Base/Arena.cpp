// 内存池实现：块链表中 firstChunk 为当前分配块，其余块为超额申请的大块。
// SPDX-License-Identifier: GPL-3.0-only

#include "Base/Arena.h"

#include <stdint.h>
#include <stdlib.h>

namespace Base {

namespace {
// 判断 alignment 是否为 2 的幂，0 不算
bool IsPowerOfTwo(size_t alignment)
{
    return alignment != 0 && (alignment & (alignment - 1)) == 0;
}
}

Arena::Arena(size_t chunkBytes, size_t maxBytes)
{
    firstChunk = nullptr;
    normalChunkBytes = chunkBytes;
    maxTotalBytes = maxBytes;
    totalCapacity = 0;
    usedBytes = 0;
    exhausted = false;
}

Arena::~Arena()
{
    Chunk* chunk = firstChunk;
    while (chunk != nullptr) {
        Chunk* nextChunk = chunk->next;
        free(chunk);
        chunk = nextChunk;
    }
}

void* Arena::AllocateFromChunk(Chunk* chunk, size_t size, size_t alignment)
{
    // 数据区紧跟块头，从已用部分的末尾按实际地址向上对齐
    uintptr_t position = reinterpret_cast<uintptr_t>(chunk + 1) + chunk->used;
    size_t padding = static_cast<size_t>(-position & (alignment - 1));
    size_t available = chunk->capacity - chunk->used;
    if (padding > available || size > available - padding) {
        return nullptr;
    }
    chunk->used += padding + size;
    usedBytes += padding + size;
    return reinterpret_cast<void*>(position + padding);
}

Arena::Chunk* Arena::AddChunk(size_t capacity)
{
    // 块头与数据区共用一次分配，总大小需要检查溢出
    if (capacity > SIZE_MAX - sizeof(Chunk)) {
        return nullptr;
    }
    Chunk* chunk = static_cast<Chunk*>(malloc(sizeof(Chunk) + capacity));
    if (chunk == nullptr) {
        return nullptr;
    }
    chunk->next = nullptr;
    chunk->capacity = capacity;
    chunk->used = 0;
    totalCapacity += capacity;
    return chunk;
}

void* Arena::Allocate(size_t size, size_t alignment)
{
    if (!IsPowerOfTwo(alignment)) {
        return nullptr;
    }
    if (size == 0) {
        size = 1;
    }

    // 先在当前分配块里尝试
    if (firstChunk != nullptr) {
        void* memory = AllocateFromChunk(firstChunk, size, alignment);
        if (memory != nullptr) {
            return memory;
        }
    }

    // 放不下时新开一块，所需大小要预留对齐填充
    if (size > SIZE_MAX - (alignment - 1)) {
        exhausted = true;
        return nullptr;
    }
    size_t needed = size + (alignment - 1);
    size_t remaining = totalCapacity < maxTotalBytes ? maxTotalBytes - totalCapacity : 0;

    bool isLarge = needed > normalChunkBytes;
    size_t chunkBytes = needed;
    if (!isLarge) {
        chunkBytes = normalChunkBytes < remaining ? normalChunkBytes : remaining;
    }
    if (chunkBytes < needed || chunkBytes > remaining) {
        exhausted = true;
        return nullptr;
    }
    Chunk* chunk = AddChunk(chunkBytes);
    if (chunk == nullptr) {
        exhausted = true;
        return nullptr;
    }
    if (isLarge && firstChunk != nullptr) {
        // 大块插在当前块之后，当前块继续使用
        chunk->next = firstChunk->next;
        firstChunk->next = chunk;
    } else {
        chunk->next = firstChunk;
        firstChunk = chunk;
    }
    // 新块为空且预留了对齐填充，分配必然成功
    return AllocateFromChunk(chunk, size, alignment);
}

void Arena::Reset()
{
    // 保留第一个容量不超过普通块大小的块，其余全部释放
    Chunk* keptChunk = nullptr;
    Chunk* chunk = firstChunk;
    while (chunk != nullptr) {
        Chunk* nextChunk = chunk->next;
        if (keptChunk == nullptr && chunk->capacity <= normalChunkBytes) {
            keptChunk = chunk;
        } else {
            free(chunk);
        }
        chunk = nextChunk;
    }
    if (keptChunk != nullptr) {
        keptChunk->next = nullptr;
        keptChunk->used = 0;
    }
    firstChunk = keptChunk;
    totalCapacity = keptChunk != nullptr ? keptChunk->capacity : 0;
    usedBytes = 0;
    exhausted = false;
}

size_t Arena::UsedBytes() const
{
    return usedBytes;
}

bool Arena::IsExhausted() const
{
    return exhausted;
}

}
