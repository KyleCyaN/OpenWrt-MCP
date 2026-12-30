// 字节序读取的单元测试。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/ByteOrder.h"

using namespace Base;

TEST_CASE(ByteOrderReads)
{
    const uint8_t bytes[9] = {0xFF, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x88};
    const uint8_t* source = bytes + 1;
    CHECK_UINT(0x0201, LoadLe16(source));
    CHECK_UINT(0x0102, LoadBe16(source));
    CHECK_UINT(0x04030201u, LoadLe32(source));
    CHECK_UINT(0x01020304u, LoadBe32(source));
    CHECK_UINT(0x8807060504030201ull, LoadLe64(source));
    CHECK_UINT(0x0102030405060788ull, LoadBe64(source));
}
