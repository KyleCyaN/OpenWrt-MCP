// PackageInstaller 单元测试：验证命令参数构造与模拟输出解析。
// SPDX-License-Identifier: GPL-3.0-only
#include "Platform/PackageInstaller.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Support/TestFramework.h"

#include <stddef.h>

namespace {

void CheckNoForbiddenFlags(const char* const* arguments)
{
    CHECK(arguments != nullptr);
    if (arguments == nullptr) {
        return;
    }
    for (size_t index = 0; arguments[index] != nullptr; ++index) {
        Base::TextView arg = Base::TextView::FromCString(arguments[index]);
        CHECK(!arg.StartsWith(Base::TextView::FromCString("--force")));
        CHECK(!arg.Equals(Base::TextView::FromCString("--allow-untrusted")));
    }
}

}

TEST_CASE(PackageInstaller_BuildCommands)
{
    Base::Arena arena(4096, 65536);
    Platform::InstallTarget target{ false, Base::TextView::FromCString("curl") };
    const char* const* args = nullptr;

    Base::Status status = Platform::BuildInstallCommand(arena, Platform::PackageFormat::NONE, "/bin/opkg", target, true, args);
    CHECK_INT(static_cast<int64_t>(Base::StatusCode::INVALID_ARGUMENT), static_cast<int64_t>(status.code));

    status = Platform::BuildInstallCommand(arena, Platform::PackageFormat::OPKG, "/bin/opkg", target, true, args);
    CHECK(status.IsOk());
    CheckNoForbiddenFlags(args);
    CHECK_TEXT("/bin/opkg", args[0]);
    CHECK_TEXT("install", args[1]);
    CHECK_TEXT("--noaction", args[2]);
    CHECK_TEXT("curl", args[3]);
    CHECK(args[4] == nullptr);

    status = Platform::BuildInstallCommand(arena, Platform::PackageFormat::OPKG, "/bin/opkg", target, false, args);
    CHECK(status.IsOk());
    CheckNoForbiddenFlags(args);
    CHECK_TEXT("/bin/opkg", args[0]);
    CHECK_TEXT("install", args[1]);
    CHECK_TEXT("curl", args[2]);
    CHECK(args[3] == nullptr);

    status = Platform::BuildInstallCommand(arena, Platform::PackageFormat::APK, "/sbin/apk", target, true, args);
    CHECK(status.IsOk());
    CheckNoForbiddenFlags(args);
    CHECK_TEXT("/sbin/apk", args[0]);
    CHECK_TEXT("add", args[1]);
    CHECK_TEXT("--simulate", args[2]);
    CHECK_TEXT("curl", args[3]);
    CHECK(args[4] == nullptr);

    status = Platform::BuildInstallCommand(arena, Platform::PackageFormat::APK, "/sbin/apk", target, false, args);
    CHECK(status.IsOk());
    CheckNoForbiddenFlags(args);
    CHECK_TEXT("/sbin/apk", args[0]);
    CHECK_TEXT("add", args[1]);
    CHECK_TEXT("curl", args[2]);
    CHECK(args[3] == nullptr);
}

TEST_CASE(PackageInstaller_ParseOpkgLines)
{
    Base::Arena arena(4096, 65536);
    Platform::InstallPlan plan(arena);
    const char* output =
        "Installing libcurl4 (8.5.0-1) to root...\n"
        "Upgrading curl on root from 8.4.0-1 to 8.5.0-1...\n"
        "Installing ca-bundle (20230311-1)\n"
        "Removing oldpkg (1.0)\n";

    Base::Status status = Platform::ParseInstallPlan(arena, Platform::PackageFormat::OPKG, Base::TextView::FromCString(output), plan);
    CHECK(status.IsOk());
    CHECK(!plan.touchesSelf);
    CHECK_UINT(0, plan.requiredBytes);
    CHECK_UINT(4, plan.changes.Count());
    CHECK(plan.changes.At(0).Equals(Base::TextView::FromCString("install libcurl4 8.5.0-1")));
    CHECK(plan.changes.At(1).Equals(Base::TextView::FromCString("upgrade curl 8.4.0-1 8.5.0-1")));
    CHECK(plan.changes.At(2).Equals(Base::TextView::FromCString("install ca-bundle 20230311-1")));
    CHECK(plan.changes.At(3).Equals(Base::TextView::FromCString("remove oldpkg 1.0")));
}

TEST_CASE(PackageInstaller_ParseApkLinesAndTouchesSelf)
{
    Base::Arena arena(4096, 65536);
    Platform::InstallPlan plan(arena);
    const char* output =
        "(1/4) Installing libcurl (8.5.0-r0)\n"
        "(2/4) Upgrading curl (8.4.0-r0 -> 8.5.0-r0)\n"
        "(3/4) Purging openwrt-mcp (1.0.0-r0)\n"
        "(4/4) Replacing busybox (1.36.0-r0 -> 1.36.1-r0)\n"
        "(5/5) Downgrading zlib (1.3.1-r0 -> 1.3.0-r0)\n"
        "OK: 12 MiB in 34 packages\n";

    Base::Status status = Platform::ParseInstallPlan(arena, Platform::PackageFormat::APK, Base::TextView::FromCString(output), plan);
    CHECK(status.IsOk());
    CHECK(plan.touchesSelf);
    CHECK_UINT(0, plan.requiredBytes);
    CHECK_UINT(5, plan.changes.Count());
    CHECK(plan.changes.At(0).Equals(Base::TextView::FromCString("install libcurl 8.5.0-r0")));
    CHECK(plan.changes.At(1).Equals(Base::TextView::FromCString("upgrade curl 8.4.0-r0 8.5.0-r0")));
    CHECK(plan.changes.At(2).Equals(Base::TextView::FromCString("remove openwrt-mcp 1.0.0-r0")));
    CHECK(plan.changes.At(3).Equals(Base::TextView::FromCString("upgrade busybox 1.36.0-r0 1.36.1-r0")));
    CHECK(plan.changes.At(4).Equals(Base::TextView::FromCString("upgrade zlib 1.3.1-r0 1.3.0-r0")));
}
