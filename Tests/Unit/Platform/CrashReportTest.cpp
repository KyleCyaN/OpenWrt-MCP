// CrashReport 单元测试：验证多架构内核崩溃解析、oops/panic 摘要过滤、core 文件名解析与数量上限。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Platform/CrashReport.h"

#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

using Base::Arena;
using Base::Array;
using Base::Status;
using Base::TextView;
using Platform::CrashRecord;
using Platform::FindKernelCrashes;
using Platform::ListCrashFiles;

namespace {

const size_t TEST_CHUNK_BYTES = 4096;
const size_t TEST_MAX_BYTES = 1048576;

TextView View(const char* text)
{
    return TextView::FromCString(text);
}

bool ContainsText(TextView haystack, const char* needle)
{
    size_t pos = 0;
    return haystack.Find(View(needle), pos);
}

bool CreateEmptyFile(const char* dirPath, const char* fileName)
{
    char fullPath[512];
    const int written = snprintf(fullPath, sizeof(fullPath), "%s/%s", dirPath, fileName);
    if (written < 0 || static_cast<size_t>(written) >= sizeof(fullPath)) {
        return false;
    }
    const int fileHandle = open(fullPath, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fileHandle < 0) {
        return false;
    }
    close(fileHandle);
    return true;
}

void RemoveTempFile(const char* dirPath, const char* fileName)
{
    char fullPath[512];
    const int written = snprintf(fullPath, sizeof(fullPath), "%s/%s", dirPath, fileName);
    if (written > 0 && static_cast<size_t>(written) < sizeof(fullPath)) {
        unlink(fullPath);
    }
}

}

TEST_CASE(CrashReportParsesX86MipsArmOomAndPanic)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    Array<CrashRecord> records(arena);

    const char* logText =
        "[   10.500] uhttpd[1234]: segfault at 00000008 ip 00401234 sp 7ff00000 error 4 in uhttpd[400000+10000]\n"
        "[   20.000] do_page_fault(): sending SIGSEGV to dropbear for invalid read access from 00000010\n"
        "[   30.000] dnsmasq[567]: unhandled signal 11 at 00000000 pc 00010000 lr 00010004\n"
        "[   40.000] Out of memory: Kill process 890 (nginx) score 500 or sacrifice child\n"
        "[   50.000] Kernel panic - not syncing: Attempted to kill init!\n"
        "[   50.001] CPU: 0 PID: 1 Comm: init Not tainted 5.15.0 #0\n"
        "[   50.002] PC is at sys_exit+0x10/0x20\n"
        "[   50.003] Code: e3a00000 e1a0f00e DEADBEEF\n"
        "[   50.004] Stack: 00000001 00000002 CAFEBABE\n"
        "[   50.005] Call Trace: [<80001234>] dump_stack+0x10/0x20\n";

    const Status status = FindKernelCrashes(arena, View(logText), 1700000000, 20, records);
    CHECK(status.IsOk());
    CHECK_UINT(5, records.Count());

    // x86 segfault
    CHECK_TEXT("segfault", records.At(0).kind);
    CHECK_INT(1700000010, records.At(0).timeSeconds);
    CHECK(records.At(0).program.Equals(View("uhttpd")));
    CHECK_INT(1234, records.At(0).processId);
    CHECK(records.At(0).signalName.Equals(View("SIGSEGV")));

    // MIPS segfault
    CHECK_TEXT("segfault", records.At(1).kind);
    CHECK_INT(1700000020, records.At(1).timeSeconds);
    CHECK(records.At(1).program.Equals(View("dropbear")));
    CHECK(records.At(1).signalName.Equals(View("SIGSEGV")));

    // ARM unhandled signal
    CHECK_TEXT("segfault", records.At(2).kind);
    CHECK_INT(1700000030, records.At(2).timeSeconds);
    CHECK(records.At(2).program.Equals(View("dnsmasq")));
    CHECK_INT(567, records.At(2).processId);
    CHECK(records.At(2).signalName.Equals(View("signal 11")));

    // OOM
    CHECK_TEXT("oom", records.At(3).kind);
    CHECK_INT(1700000040, records.At(3).timeSeconds);
    CHECK(records.At(3).program.Equals(View("nginx")));
    CHECK_INT(890, records.At(3).processId);

    // Panic: summary 不含 Code: 和 Stack:
    CHECK_TEXT("panic", records.At(4).kind);
    CHECK_INT(1700000050, records.At(4).timeSeconds);
    CHECK(ContainsText(records.At(4).summary, "PC is at sys_exit"));
    CHECK(ContainsText(records.At(4).summary, "Call Trace:"));
    CHECK(!ContainsText(records.At(4).summary, "DEADBEEF"));
    CHECK(!ContainsText(records.At(4).summary, "CAFEBABE"));
}

TEST_CASE(CrashReportListsFourCoreFileNameFormatsAndRespectsLimit)
{
    char tempTemplate[] = "/tmp/openwrt-mcp-XXXXXX";
    char* tempDir = mkdtemp(tempTemplate);
    CHECK(tempDir != nullptr);
    if (tempDir == nullptr) {
        return;
    }

    CHECK(CreateEmptyFile(tempDir, "core"));
    CHECK(CreateEmptyFile(tempDir, "core.4321"));
    CHECK(CreateEmptyFile(tempDir, "myapp.core"));
    CHECK(CreateEmptyFile(tempDir, "uhttpd.1700000100.999.11.core"));
    CHECK(CreateEmptyFile(tempDir, "not-a-core.txt"));

    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    Array<CrashRecord> records(arena);
    const Status status = ListCrashFiles(arena, tempDir, "core", 10, records);
    CHECK(status.IsOk());
    CHECK_UINT(4, records.Count());

    bool foundOpenWrtCore = false;
    for (size_t index = 0; index < records.Count(); ++index) {
        const CrashRecord& item = records.At(index);
        CHECK_TEXT("core", item.kind);
        if (item.program.Equals(View("uhttpd"))) {
            foundOpenWrtCore = true;
            CHECK_INT(1700000100, item.timeSeconds);
            CHECK_INT(999, item.processId);
            CHECK(item.signalName.Equals(View("signal 11")));
        }
    }
    CHECK(foundOpenWrtCore);

    // 验证数量上限
    Array<CrashRecord> limited(arena);
    const Status limitStatus = ListCrashFiles(arena, tempDir, "core", 2, limited);
    CHECK(limitStatus.IsOk());
    CHECK_UINT(2, limited.Count());

    RemoveTempFile(tempDir, "core");
    RemoveTempFile(tempDir, "core.4321");
    RemoveTempFile(tempDir, "myapp.core");
    RemoveTempFile(tempDir, "uhttpd.1700000100.999.11.core");
    RemoveTempFile(tempDir, "not-a-core.txt");
    rmdir(tempDir);
}

TEST_CASE(CrashReportParsesOopsAndExcludesCodeAndStack)
{
    Arena arena(TEST_CHUNK_BYTES, TEST_MAX_BYTES);
    Array<CrashRecord> records(arena);

    const char* logText =
        "[   60.000] Internal error: Oops: 17 [#1] ARM\n"
        "[   60.001] PC is at foo+0x0/0x10\n"
        "[   60.002] Code: DEADBEEF\n"
        "[   60.003] Stack: CAFEBABE\n";

    const Status status = FindKernelCrashes(arena, View(logText), 0, 10, records);
    CHECK(status.IsOk());
    CHECK_UINT(1, records.Count());
    CHECK_TEXT("oops", records.At(0).kind);
    CHECK(ContainsText(records.At(0).summary, "PC is at foo"));
    CHECK(!ContainsText(records.At(0).summary, "DEADBEEF"));
    CHECK(!ContainsText(records.At(0).summary, "CAFEBABE"));
}
