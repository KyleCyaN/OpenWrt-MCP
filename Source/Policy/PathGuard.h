// 路径检查：判断受保护的路径，并安全地打开文件和目录。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextView.h"

#include <stddef.h>

namespace Policy {

// 真实路径是否受保护：密码文件、私钥、本程序的配置、进程的私有信息等
bool IsProtectedPath(Base::TextView realPath);

// 安全地打开普通文件用于读取：跟随符号链接后检查真实路径，不会阻塞；
// 成功时 fileDescriptor 由调用者关闭，realPath 指向 arena
[[nodiscard]] Base::Status OpenGuardedFile(Base::Arena& arena, Base::TextView path, int& fileDescriptor, Base::TextView& realPath);

// 安全地打开目录，规则相同
[[nodiscard]] Base::Status OpenGuardedDirectory(Base::Arena& arena, Base::TextView path, int& fileDescriptor, Base::TextView& realPath);

}
