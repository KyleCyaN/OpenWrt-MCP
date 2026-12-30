// ProcessGuard 单元测试。
// SPDX-License-Identifier: GPL-3.0-only
#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Tools/ProcessGuard.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {

bool WriteProcStat(const char* procRoot, int processId, const char* name, int parentId)
{
    char pidDir[256];
    int dirWritten = snprintf(pidDir, sizeof(pidDir), "%s/%d", procRoot, processId);
    if (dirWritten < 0 || static_cast<size_t>(dirWritten) >= sizeof(pidDir)) {
        return false;
    }
    if (mkdir(pidDir, 0755) != 0) {
        return false;
    }

    char statPath[256];
    int statWritten = snprintf(statPath, sizeof(statPath), "%s/stat", pidDir);
    if (statWritten < 0 || static_cast<size_t>(statWritten) >= sizeof(statPath)) {
        return false;
    }
    int fileDescriptor = open(statPath, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fileDescriptor < 0) {
        return false;
    }

    char content[512];
    int contentWritten = snprintf(content, sizeof(content), "%d (%s) S %d 1 1 0 -1 4194304 0 0 0 0 0 0 0 20 0 1 0 100 4096 10", processId, name, parentId);
    if (contentWritten < 0 || static_cast<size_t>(contentWritten) >= sizeof(content)) {
        close(fileDescriptor);
        return false;
    }
    ssize_t bytesWritten = write(fileDescriptor, content, static_cast<size_t>(contentWritten));
    close(fileDescriptor);
    return bytesWritten == contentWritten;
}

void RemoveProcStat(const char* procRoot, int processId)
{
    char statPath[256];
    int statWritten = snprintf(statPath, sizeof(statPath), "%s/%d/stat", procRoot, processId);
    if (statWritten > 0 && static_cast<size_t>(statWritten) < sizeof(statPath)) {
        unlink(statPath);
    }
    char pidDir[256];
    int dirWritten = snprintf(pidDir, sizeof(pidDir), "%s/%d", procRoot, processId);
    if (dirWritten > 0 && static_cast<size_t>(dirWritten) < sizeof(pidDir)) {
        rmdir(pidDir);
    }
}

}  // namespace

TEST_CASE(ProcessGuard_ProtectsSystemAndAncestorProcesses)
{
    char tempTemplate[] = "/tmp/openwrt-mcp-procguard-XXXXXX";
    char* procRoot = mkdtemp(tempTemplate);
    CHECK(procRoot != nullptr);
    if (procRoot == nullptr) {
        return;
    }

    CHECK(WriteProcStat(procRoot, 1, "procd", 0));
    CHECK(WriteProcStat(procRoot, 2, "kthreadd", 0));
    CHECK(WriteProcStat(procRoot, 10, "kworker/0:0", 2));
    CHECK(WriteProcStat(procRoot, 20, "dropbear", 1));
    CHECK(WriteProcStat(procRoot, 30, "sh", 20));
    CHECK(WriteProcStat(procRoot, 40, "openwrt-mcp", 30));
    CHECK(WriteProcStat(procRoot, 50, "uhttpd", 1));

    Base::Arena arena(4096, 65536);

    Base::Status status = Tools::CheckProcessTarget(arena, procRoot, 0, 40);
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::INVALID_ARGUMENT), static_cast<int64_t>(status.code));

    status = Tools::CheckProcessTarget(arena, procRoot, 1, 40);
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::PERMISSION_DENIED), static_cast<int64_t>(status.code));

    status = Tools::CheckProcessTarget(arena, procRoot, 2, 40);
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::PERMISSION_DENIED), static_cast<int64_t>(status.code));

    status = Tools::CheckProcessTarget(arena, procRoot, 10, 40);
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::PERMISSION_DENIED), static_cast<int64_t>(status.code));

    status = Tools::CheckProcessTarget(arena, procRoot, 20, 40);
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::PERMISSION_DENIED), static_cast<int64_t>(status.code));

    status = Tools::CheckProcessTarget(arena, procRoot, 30, 40);
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::PERMISSION_DENIED), static_cast<int64_t>(status.code));

    status = Tools::CheckProcessTarget(arena, procRoot, 40, 40);
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::PERMISSION_DENIED), static_cast<int64_t>(status.code));

    status = Tools::CheckProcessTarget(arena, procRoot, 50, 40);
    CHECK(status.IsOk());

    status = Tools::CheckProcessTarget(arena, procRoot, 999, 40);
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::NOT_FOUND), static_cast<int64_t>(status.code));

    RemoveProcStat(procRoot, 1);
    RemoveProcStat(procRoot, 2);
    RemoveProcStat(procRoot, 10);
    RemoveProcStat(procRoot, 20);
    RemoveProcStat(procRoot, 30);
    RemoveProcStat(procRoot, 40);
    RemoveProcStat(procRoot, 50);
    rmdir(procRoot);
}
