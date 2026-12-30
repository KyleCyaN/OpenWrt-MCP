// ServiceAction 单元测试：服务名校验、禁止与敏感名单、脚本权限检查与执行。
// SPDX-License-Identifier: GPL-3.0-only
#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Platform/ServiceAction.h"
#include "System/Clock.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

using Base::Arena;
using Base::Status;
using Base::StatusCode;
using Base::TextBuffer;
using Base::TextView;
using Platform::IsForbiddenService;
using Platform::IsSensitiveService;
using Platform::IsValidServiceName;
using Platform::RunServiceAction;
using Platform::ServiceAction;

namespace {

const size_t TEST_ARENA_CHUNK = 4096;
const size_t TEST_ARENA_MAX = 65536;
const int64_t TEST_TIMEOUT_MS = 5000;

TextView View(const char* text)
{
    return TextView::FromCString(text);
}

bool WriteScriptFile(const char* directory, const char* name, const char* content, mode_t mode)
{
    char path[512];
    const int written = snprintf(path, sizeof(path), "%s/%s", directory, name);
    if (written < 0 || static_cast<size_t>(written) >= sizeof(path)) {
        return false;
    }
    const int descriptor = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (descriptor < 0) {
        return false;
    }
    const size_t length = strlen(content);
    const ssize_t bytesWritten = write(descriptor, content, length);
    close(descriptor);
    if (bytesWritten < 0 || static_cast<size_t>(bytesWritten) != length) {
        return false;
    }
    return chmod(path, mode) == 0;
}

void RemoveFileInDir(const char* directory, const char* name)
{
    char path[512];
    const int written = snprintf(path, sizeof(path), "%s/%s", directory, name);
    if (written >= 0 && static_cast<size_t>(written) < sizeof(path)) {
        unlink(path);
    }
}

} // namespace

TEST_CASE(ServiceActionValidatesNames)
{
    CHECK(IsValidServiceName(View("dnsmasq")));
    CHECK(IsValidServiceName(View("my_svc-1.0")));
    CHECK(!IsValidServiceName(View("")));
    CHECK(!IsValidServiceName(View(".hidden")));
    CHECK(!IsValidServiceName(View("-option")));
    CHECK(!IsValidServiceName(View("../x")));
    CHECK(!IsValidServiceName(View("a/b")));
}

TEST_CASE(ServiceActionForbiddenAndSensitiveLists)
{
    const char* const forbidden[] = {"openwrt-mcp", "rpcd", "ubus", "boot", "done", "umount", "sysctl", "system"};
    for (size_t index = 0; index < sizeof(forbidden) / sizeof(forbidden[0]); ++index) {
        CHECK(IsForbiddenService(View(forbidden[index])));
    }
    CHECK(!IsForbiddenService(View("dnsmasq")));

    const char* const sensitive[] = {"network", "firewall", "dropbear", "sshd", "uhttpd", "nginx", "wpad", "netifd"};
    for (size_t index = 0; index < sizeof(sensitive) / sizeof(sensitive[0]); ++index) {
        CHECK(IsSensitiveService(View(sensitive[index])));
    }
    CHECK(!IsSensitiveService(View("dnsmasq")));
}

TEST_CASE(RunServiceActionExecutesAndChecksPermissions)
{
    char dirTemplate[] = "/tmp/openwrt-mcp-svcact-XXXXXX";
    char* tempDir = mkdtemp(dirTemplate);
    CHECK(tempDir != nullptr);
    if (tempDir == nullptr) {
        return;
    }

    CHECK(WriteScriptFile(tempDir, "demo", "#!/bin/sh\necho \"$1\"\nexit 3\n", 0755));
    CHECK(WriteScriptFile(tempDir, "writable", "#!/bin/sh\nexit 0\n", 0777));

    char targetPath[512];
    char linkPath[512];
    const int targetWritten = snprintf(targetPath, sizeof(targetPath), "%s/demo", tempDir);
    const int linkWritten = snprintf(linkPath, sizeof(linkPath), "%s/symlink_svc", tempDir);
    CHECK(targetWritten > 0 && static_cast<size_t>(targetWritten) < sizeof(targetPath));
    CHECK(linkWritten > 0 && static_cast<size_t>(linkWritten) < sizeof(linkPath));
    CHECK(symlink(targetPath, linkPath) == 0);

    Arena arena(TEST_ARENA_CHUNK, TEST_ARENA_MAX);
    TextBuffer output(arena, 4096);
    int exitCode = 0;
    const Status okStatus = RunServiceAction(tempDir, View("demo"), ServiceAction::RESTART, System::MonotonicMs() + TEST_TIMEOUT_MS, output, exitCode);
    CHECK(okStatus.IsOk());
    CHECK_INT(3, exitCode);
    CHECK(output.View().Trim().Equals(View("restart")));

    TextBuffer dummyOutput(arena, 4096);
    int dummyCode = 0;
    CHECK(RunServiceAction(tempDir, View("writable"), ServiceAction::START, System::MonotonicMs() + TEST_TIMEOUT_MS, dummyOutput, dummyCode).code == StatusCode::PERMISSION_DENIED);
    CHECK(RunServiceAction(tempDir, View("symlink_svc"), ServiceAction::START, System::MonotonicMs() + TEST_TIMEOUT_MS, dummyOutput, dummyCode).code == StatusCode::PERMISSION_DENIED);
    CHECK(RunServiceAction(tempDir, View("missing"), ServiceAction::START, System::MonotonicMs() + TEST_TIMEOUT_MS, dummyOutput, dummyCode).code == StatusCode::NOT_FOUND);
    CHECK(RunServiceAction(tempDir, View("../x"), ServiceAction::START, System::MonotonicMs() + TEST_TIMEOUT_MS, dummyOutput, dummyCode).code == StatusCode::INVALID_ARGUMENT);
    CHECK(RunServiceAction(tempDir, View("-x"), ServiceAction::START, System::MonotonicMs() + TEST_TIMEOUT_MS, dummyOutput, dummyCode).code == StatusCode::INVALID_ARGUMENT);
    CHECK(RunServiceAction(tempDir, View("openwrt-mcp"), ServiceAction::STOP, System::MonotonicMs() + TEST_TIMEOUT_MS, dummyOutput, dummyCode).code == StatusCode::PERMISSION_DENIED);

    RemoveFileInDir(tempDir, "demo");
    RemoveFileInDir(tempDir, "writable");
    RemoveFileInDir(tempDir, "symlink_svc");
    rmdir(tempDir);
}
