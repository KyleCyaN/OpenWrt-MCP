// TraceReport 单元测试。
// SPDX-License-Identifier: GPL-3.0-only
#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Platform/TraceReport.h"

TEST_CASE(TraceReport_ParsesAllLineFormsAndRespectsMaximum)
{
    const char* sample =
        "openat(AT_FDCWD, \"\", O_RDONLY) = -1 ENOENT (No such file or directory) <0.000021>\n"
        "[pid 123] read(3, \"\", 128) = 128 <0.000010>\n"
        "456 write(1, \") = \", 4) = 4\n"
        "[pid 123] futex(0x1234, FUTEX_WAIT) <unfinished ...>\n"
        "[pid 123] <... futex resumed> ) = 0 <0.000100>\n"
        "+++ exited with 0 +++\n"
        "--- SIGCHLD {si_signo=SIGCHLD} ---\n"
        "garbled line without parens\n"
        "close(3) = 0 <0.000005>\n";

    Base::Arena arena(8192, 65536);
    Base::Array<Platform::TraceCall> calls(arena);
    Base::Array<Platform::TraceCount> counts(arena);
    size_t skippedLines = 0;

    Base::Status status = Platform::ParseTrace(arena, Base::TextView::FromCString(sample), 4, calls, counts, skippedLines);
    CHECK(status.IsOk());
    CHECK_UINT(1, skippedLines);
    CHECK_UINT(4, calls.Count());

    // 第 1 条：openat 带错误
    CHECK_INT(0, calls.At(0).processId);
    CHECK(calls.At(0).name.Equals(Base::TextView::FromCString("openat")));
    CHECK(calls.At(0).result.Equals(Base::TextView::FromCString("-1")));
    CHECK(calls.At(0).errorName.Equals(Base::TextView::FromCString("ENOENT")));
    CHECK_INT(21, calls.At(0).durationMicroseconds);

    // 第 2 条：[pid 123]
    CHECK_INT(123, calls.At(1).processId);
    CHECK(calls.At(1).name.Equals(Base::TextView::FromCString("read")));
    CHECK_INT(10, calls.At(1).durationMicroseconds);

    // 第 3 条：456 前缀 + 引号内 ") = " + 无 -T 时间
    CHECK_INT(456, calls.At(2).processId);
    CHECK(calls.At(2).name.Equals(Base::TextView::FromCString("write")));
    CHECK(calls.At(2).result.Equals(Base::TextView::FromCString("4")));
    CHECK_INT(-1, calls.At(2).durationMicroseconds);

    // 第 4 条：resumed 行
    CHECK_INT(123, calls.At(3).processId);
    CHECK(calls.At(3).name.Equals(Base::TextView::FromCString("futex")));
    CHECK_UINT(0, calls.At(3).arguments.length);
    CHECK(calls.At(3).result.Equals(Base::TextView::FromCString("0")));
    CHECK_INT(100, calls.At(3).durationMicroseconds);

    // close 超过 maximumCalls 后仍计入 counts
    bool foundClose = false;
    for (size_t index = 0; index < counts.Count(); ++index) {
        if (counts.At(index).name.Equals(Base::TextView::FromCString("close"))) {
            foundClose = true;
            CHECK_UINT(1, counts.At(index).calls);
            CHECK_UINT(5, counts.At(index).microseconds);
        }
    }
    CHECK(foundClose);
}
