// SHA-256 实现：分组填充、八轮常量、摘要十六进制输出与常量时间比较。
// SPDX-License-Identifier: GPL-3.0-only

#include "Base/Sha256.h"

#include "Base/ByteOrder.h"

#include <string.h>

namespace Base {

namespace {
// 轮常量 FRAC(CUBE_ROOT(PRIME_k)) 的前 32 位
const uint32_t ROUND_CONSTANTS[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

// 初始摘要值：前 8 个素数平方根小数部分的前 32 位
const uint32_t INITIAL_STATE[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
};

// 小写十六进制字符表
const char HEX_DIGITS[17] = "0123456789abcdef";

// 循环右移
uint32_t RotateRight(uint32_t value, uint32_t bits)
{
    return (value >> bits) | (value << (32u - bits));
}
}

Sha256::Sha256()
{
    for (int index = 0; index < 8; ++index) {
        state[index] = INITIAL_STATE[index];
    }
    memset(pending, 0, sizeof(pending));
    pendingLength = 0;
    totalBytes = 0;
}

void Sha256::ProcessBlock(const uint8_t* block)
{
    // 前 16 个字直接按大端读入，其余扩展
    uint32_t words[64];
    for (int index = 0; index < 16; ++index) {
        words[index] = LoadBe32(block + index * 4);
    }
    for (int index = 16; index < 64; ++index) {
        uint32_t previous15 = words[index - 15];
        uint32_t previous2 = words[index - 2];
        uint32_t sigma0 = RotateRight(previous15, 7u) ^ RotateRight(previous15, 18u) ^ (previous15 >> 3);
        uint32_t sigma1 = RotateRight(previous2, 17u) ^ RotateRight(previous2, 19u) ^ (previous2 >> 10);
        words[index] = words[index - 16] + sigma0 + words[index - 7] + sigma1;
    }

    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];
    uint32_t e = state[4];
    uint32_t f = state[5];
    uint32_t g = state[6];
    uint32_t h = state[7];

    for (int index = 0; index < 64; ++index) {
        uint32_t sum1 = RotateRight(e, 6u) ^ RotateRight(e, 11u) ^ RotateRight(e, 25u);
        uint32_t choose = (e & f) ^ (~e & g);
        uint32_t temporary1 = h + sum1 + choose + ROUND_CONSTANTS[index] + words[index];
        uint32_t sum0 = RotateRight(a, 2u) ^ RotateRight(a, 13u) ^ RotateRight(a, 22u);
        uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temporary2 = sum0 + majority;

        h = g;
        g = f;
        f = e;
        e = d + temporary1;
        d = c;
        c = b;
        b = a;
        a = temporary1 + temporary2;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

void Sha256::Update(const void* data, size_t length)
{
    if (length == 0) {
        return;
    }
    const uint8_t* bytes = static_cast<const uint8_t*>(data);
    totalBytes += static_cast<uint64_t>(length);

    // 缓冲未满时先尽量填满缓冲
    if (pendingLength > 0) {
        size_t room = sizeof(pending) - pendingLength;
        size_t copied = length < room ? length : room;
        memcpy(pending + pendingLength, bytes, copied);
        pendingLength += copied;
        bytes += copied;
        length -= copied;
        if (pendingLength == sizeof(pending)) {
            ProcessBlock(pending);
            pendingLength = 0;
        }
    }
    // 整块数据直接处理
    while (length >= sizeof(pending)) {
        ProcessBlock(bytes);
        bytes += sizeof(pending);
        length -= sizeof(pending);
    }
    // 剩余部分留在缓冲里
    if (length > 0) {
        memcpy(pending + pendingLength, bytes, length);
        pendingLength += length;
    }
}

void Sha256::Finish(uint8_t digest[SHA256_BYTES])
{
    // 追加 0x80，再补 0 到 56 字节，最后写入 64 位大端比特长度
    uint64_t bitLength = totalBytes * 8;
    pending[pendingLength] = 0x80;
    ++pendingLength;
    if (pendingLength > sizeof(pending) - 8) {
        memset(pending + pendingLength, 0, sizeof(pending) - pendingLength);
        ProcessBlock(pending);
        pendingLength = 0;
    }
    memset(pending + pendingLength, 0, sizeof(pending) - pendingLength);
    pending[sizeof(pending) - 8] = static_cast<uint8_t>(bitLength >> 56);
    pending[sizeof(pending) - 7] = static_cast<uint8_t>(bitLength >> 48);
    pending[sizeof(pending) - 6] = static_cast<uint8_t>(bitLength >> 40);
    pending[sizeof(pending) - 5] = static_cast<uint8_t>(bitLength >> 32);
    pending[sizeof(pending) - 4] = static_cast<uint8_t>(bitLength >> 24);
    pending[sizeof(pending) - 3] = static_cast<uint8_t>(bitLength >> 16);
    pending[sizeof(pending) - 2] = static_cast<uint8_t>(bitLength >> 8);
    pending[sizeof(pending) - 1] = static_cast<uint8_t>(bitLength);
    ProcessBlock(pending);
    pendingLength = 0;

    for (int index = 0; index < 8; ++index) {
        digest[index * 4] = static_cast<uint8_t>(state[index] >> 24);
        digest[index * 4 + 1] = static_cast<uint8_t>(state[index] >> 16);
        digest[index * 4 + 2] = static_cast<uint8_t>(state[index] >> 8);
        digest[index * 4 + 3] = static_cast<uint8_t>(state[index]);
    }
}

Status AppendHex(TextBuffer& output, const uint8_t* data, size_t length)
{
    for (size_t index = 0; index < length; ++index) {
        char digits[2];
        digits[0] = HEX_DIGITS[data[index] >> 4];
        digits[1] = HEX_DIGITS[data[index] & 0x0Fu];
        TextView pair;
        pair.data = digits;
        pair.length = 2;
        Status status = output.Append(pair);
        if (!status.IsOk()) {
            return status;
        }
    }
    return Status::Ok();
}

bool ConstantTimeEquals(const uint8_t* left, const uint8_t* right, size_t length)
{
    // 全部字节都参与比较，不提前返回
    volatile uint8_t difference = 0;
    for (size_t index = 0; index < length; ++index) {
        difference = static_cast<uint8_t>(difference | (left[index] ^ right[index]));
    }
    return difference == 0;
}

}
