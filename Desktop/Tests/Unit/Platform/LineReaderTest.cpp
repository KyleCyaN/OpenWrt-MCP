// 按行读取器单元测试：验证 CRLF、空行、无换行结尾与行长上限边界。
// SPDX-License-Identifier: GPL-3.0-only
#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/TextView.h"
#include "Platform/ChildProcess.h"
#include "Platform/LineReader.h"
#include "Support/TestFramework.h"

// 覆盖 \r\n、空行、最后一行没有换行、刚好等于上限、超过上限返回 TOO_LONG
TEST_CASE(PlatformLineReaderBoundaries)
{
    Base::Arena arena(4096, 65536);
    Base::Array<Base::TextView> args(arena);
    CHECK(args.Push(Base::TextView::FromCString(PLATFORM_HELPER_PATH)).IsOk());
    CHECK(args.Push(Base::TextView{"arguments", 9}).IsOk());
    CHECK(args.Push(Base::TextView{"alpha", 5}).IsOk());
    CHECK(args.Push(Base::TextView{"", 0}).IsOk());
    CHECK(args.Push(Base::TextView{"12345678", 8}).IsOk());
    CHECK(args.Push(Base::TextView{"123456789", 9}).IsOk());

    Platform::ChildProcess process;
    CHECK(process.Start(args).IsOk());

    Platform::LineReader reader(process.OutputStream(), 8);
    Base::TextView line;

    CHECK(reader.ReadLine(line) == Platform::ReadResult::LINE);
    CHECK(line.Equals(Base::TextView{"alpha", 5}));

    CHECK(reader.ReadLine(line) == Platform::ReadResult::LINE);
    CHECK_UINT(0, line.length);

    CHECK(reader.ReadLine(line) == Platform::ReadResult::LINE);
    CHECK(line.Equals(Base::TextView{"12345678", 8}));

    CHECK(reader.ReadLine(line) == Platform::ReadResult::TOO_LONG);
    process.Close();
}
