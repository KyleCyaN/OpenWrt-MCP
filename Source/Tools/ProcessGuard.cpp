// 进程保护检查：拒绝内核线程、关键系统守护进程及当前会话祖先进程。
// SPDX-License-Identifier: GPL-3.0-only
#include "Tools/ProcessGuard.h"

#include "Base/TextView.h"
#include "System/ProcFs.h"

#include <stddef.h>

namespace {

const char* const PROTECTED_PROCESS_NAMES[] = {
    "sshd",
    "dropbear",
    "procd",
    "ubusd",
    "rpcd",
    "netifd",
    "openwrt-mcp",
};

const size_t MAX_ANCESTOR_DEPTH = 64;

bool IsProtectedName(Base::TextView name)
{
    const size_t count = sizeof(PROTECTED_PROCESS_NAMES) / sizeof(PROTECTED_PROCESS_NAMES[0]);
    for (size_t index = 0; index < count; ++index) {
        if (name.Equals(Base::TextView::FromCString(PROTECTED_PROCESS_NAMES[index]))) {
            return true;
        }
    }
    return false;
}

}  // namespace

namespace Tools {

Base::Status CheckProcessTarget(Base::Arena& arena, const char* procRoot, int processId, int selfId)
{
    if (processId < 1) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "processId: must be positive");
    }
    if (processId == 1 || processId == 2) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "this process is protected");
    }

    System::ProcessInfo targetInfo = {};
    Base::Status status = System::ReadProcess(arena, procRoot, processId, targetInfo);
    if (!status.IsOk()) {
        return status;
    }

    if (targetInfo.parentId == 2 || targetInfo.parentId == 0) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "this process is protected");
    }
    if (IsProtectedName(targetInfo.name)) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "this process is protected");
    }

    int currentId = selfId;
    for (size_t depth = 0; depth < MAX_ANCESTOR_DEPTH && currentId > 0; ++depth) {
        if (currentId == processId) {
            return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "this process is protected");
        }
        if (currentId == 1) {
            break;
        }
        System::ProcessInfo ancestorInfo = {};
        Base::Status ancestorStatus = System::ReadProcess(arena, procRoot, currentId, ancestorInfo);
        if (!ancestorStatus.IsOk()) {
            break;
        }
        if (ancestorInfo.parentId <= 0 || ancestorInfo.parentId == currentId) {
            break;
        }
        currentId = ancestorInfo.parentId;
    }

    return Base::Status::Ok();
}

}  // namespace Tools
