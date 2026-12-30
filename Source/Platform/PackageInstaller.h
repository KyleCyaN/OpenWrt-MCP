// 软件包安装器：构造 opkg 与 apk 的安装命令参数，并解析模拟输出。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Platform/PackageManager.h"

#include <stdint.h>

namespace Platform {

// 要安装的目标：isFile 为 true 时 value 是本地包文件的绝对路径，否则是包名
struct InstallTarget {
    bool isFile;
    Base::TextView value;
};

// 模拟的结果；changes 每项形如 "install 名字 版本" 或 "upgrade 名字 旧版本 新版本"；requiredBytes 不知道时为 0
struct InstallPlan {
    Base::Array<Base::TextView> changes;
    uint64_t requiredBytes;
    bool touchesSelf;

    explicit InstallPlan(Base::Arena& arena) : changes(arena), requiredBytes(0), touchesSelf(false) {}
};

// 拼出命令参数；arguments 以 nullptr 结尾
[[nodiscard]] Base::Status BuildInstallCommand(Base::Arena& arena, PackageFormat kind, const char* program, const InstallTarget& target, bool isSimulation, const char* const*& arguments);

// 解析模拟的输出
[[nodiscard]] Base::Status ParseInstallPlan(Base::Arena& arena, PackageFormat kind, Base::TextView output, InstallPlan& plan);

}
