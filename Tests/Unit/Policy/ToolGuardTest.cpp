// 授权范围的单元测试：授权项匹配、授权目录判断、规范路径与不可改动位置。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/TextView.h"
#include "Policy/ToolGuard.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>

using Base::Arena;
using Base::Array;
using Base::TextView;
using Policy::HasGrant;
using Policy::IsImmutablePath;
using Policy::IsNormalizedPath;
using Policy::IsUnderGrantedPath;

namespace {
// 测试用内存池的块大小与总量上限
const size_t ARENA_CHUNK_BYTES = 4096;
const size_t ARENA_MAX_BYTES = 1048576;

// 由常量文本构造视图
TextView View(const char* text)
{
    return TextView::FromCString(text);
}

// 任何工具都不能改动的位置；每个位置及它下面的一个文件都必须判为不可改动
const char* const IMMUTABLE_PATHS[] = {
    "/usr/sbin/openwrt-mcp",
    "/etc/config/openwrt-mcp",
    "/etc/init.d/openwrt-mcp",
    "/etc/openwrt-mcp",
    "/var/run/openwrt-mcp",
    "/tmp/run/openwrt-mcp",
    "/run/openwrt-mcp",
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/dropbear",
    "/root/.ssh",
    "/etc/ssh",
    "/etc/config/rpcd",
    "/usr/share/rpcd",
    "/lib/upgrade/keep.d",
    "/etc/sysupgrade.conf",
    "/proc",
    "/sys",
    "/dev",
    "/root/.ssh/authorized_keys",
    "/etc/config/openwrt-mcp/openwrt-mcp",
    "/dev/null",
};
const size_t IMMUTABLE_PATH_COUNT = sizeof(IMMUTABLE_PATHS) / sizeof(IMMUTABLE_PATHS[0]);
}

TEST_CASE(ToolGuardHasGrant)
{
    // 没有授权数组时一律拒绝
    CHECK(!HasGrant(nullptr, View("uci_set")));

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    Array<TextView> grants(arena);
    // 空数组
    CHECK(!HasGrant(&grants, View("uci_set")));

    CHECK(grants.Push(View("uci_set")).IsOk());
    CHECK(grants.Push(View("service.restart")).IsOk());
    // 完全相同的一项
    CHECK(HasGrant(&grants, View("uci_set")));
    CHECK(HasGrant(&grants, View("service.restart")));
    // 大小写不同、只差一部分都不算
    CHECK(!HasGrant(&grants, View("UCI_SET")));
    CHECK(!HasGrant(&grants, View("service")));
    CHECK(!HasGrant(&grants, View("uci_set ")));
}

TEST_CASE(ToolGuardHasGrantRejectsEmptyValue)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    Array<TextView> grants(arena);
    CHECK(grants.Push(View("")).IsOk());
    // 空文本也按内容比较
    CHECK(HasGrant(&grants, View("")));
    CHECK(!HasGrant(&grants, View("x")));
}

TEST_CASE(ToolGuardUnderGrantedPath)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    Array<TextView> paths(arena);
    CHECK(paths.Push(View("/root/dev")).IsOk());

    // 目录里面的路径算在授权目录里
    CHECK(IsUnderGrantedPath(&paths, View("/root/dev/a")));
    CHECK(IsUnderGrantedPath(&paths, View("/root/dev/a/b/c")));
    // 目录本身不算
    CHECK(!IsUnderGrantedPath(&paths, View("/root/dev")));
    // 名字只是以授权目录开头的相邻目录不算
    CHECK(!IsUnderGrantedPath(&paths, View("/root/device/a")));
    // 带 .. 的路径不是规范路径
    CHECK(!IsUnderGrantedPath(&paths, View("/root/dev/../x")));
    // 目录后面只有斜杠也不算
    CHECK(!IsUnderGrantedPath(&paths, View("/root/dev/")));
    // 不合规范的被检查路径一律拒绝
    CHECK(!IsUnderGrantedPath(&paths, View("root/dev/a")));
    CHECK(!IsUnderGrantedPath(&paths, View("/root//dev/a")));
    CHECK(!IsUnderGrantedPath(&paths, View("/root/dev/./a")));
    CHECK(!IsUnderGrantedPath(&paths, View("/root/dev/a/")));

    // 没有授权数组
    CHECK(!IsUnderGrantedPath(nullptr, View("/root/dev/a")));

    // 空数组
    Array<TextView> emptyPaths(arena);
    CHECK(!IsUnderGrantedPath(&emptyPaths, View("/root/dev/a")));

    // "/"、"root"、"/root/" 这些不规范或宽泛的授权一律不起作用
    Array<TextView> oddPaths(arena);
    CHECK(oddPaths.Push(View("/")).IsOk());
    CHECK(oddPaths.Push(View("root")).IsOk());
    CHECK(oddPaths.Push(View("/root/")).IsOk());
    CHECK(!IsUnderGrantedPath(&oddPaths, View("/root/dev/a")));
    CHECK(!IsUnderGrantedPath(&oddPaths, View("/etc/x")));
    CHECK(!IsUnderGrantedPath(&oddPaths, View("/root/x")));

    // 多个授权目录里只要有一个匹配就行
    CHECK(oddPaths.Push(View("/etc/config")).IsOk());
    CHECK(IsUnderGrantedPath(&oddPaths, View("/etc/config/network")));
    CHECK(!IsUnderGrantedPath(&oddPaths, View("/etc/config")));
}

TEST_CASE(ToolGuardNormalizedPath)
{
    // 合法路径
    CHECK(IsNormalizedPath(View("/root/dev")));
    CHECK(IsNormalizedPath(View("/etc/config/network")));
    CHECK(IsNormalizedPath(View("/a")));
    CHECK(IsNormalizedPath(View("/root/dev/..x")));
    // 长度只有 1 的 "/" 不算
    CHECK(!IsNormalizedPath(View("/")));
    CHECK(!IsNormalizedPath(View("")));
    // 必须是绝对路径
    CHECK(!IsNormalizedPath(View("root/dev")));
    CHECK(!IsNormalizedPath(View("./root")));
    // 不以斜杠结尾
    CHECK(!IsNormalizedPath(View("/root/")));
    // 没有空段
    CHECK(!IsNormalizedPath(View("//root")));
    CHECK(!IsNormalizedPath(View("/root//dev")));
    // 没有 "." 和 ".."
    CHECK(!IsNormalizedPath(View("/root/.")));
    CHECK(!IsNormalizedPath(View("/root/..")));
    CHECK(!IsNormalizedPath(View("/root/./dev")));
    CHECK(!IsNormalizedPath(View("/root/../dev")));
    // 没有控制字符
    CHECK(!IsNormalizedPath(View("/root/de\tv")));
    CHECK(!IsNormalizedPath(View("/root/de\nv")));
    CHECK(!IsNormalizedPath(View("/root/de\x7fv")));
    // 最后一个字符是斜杠以外，带空格是普通字符
    CHECK(IsNormalizedPath(View("/root/dev x")));
    // 长度上限是 4095
    char longPath[4100];
    longPath[0] = '/';
    memset(longPath + 1, 'a', 4094);
    longPath[4095] = '\0';
    CHECK(IsNormalizedPath(View(longPath)));
    longPath[4095] = 'a';
    longPath[4096] = '\0';
    CHECK(!IsNormalizedPath(View(longPath)));
    // 空视图
    TextView emptyView;
    emptyView.data = nullptr;
    emptyView.length = 0;
    CHECK(!IsNormalizedPath(emptyView));
}

TEST_CASE(ToolGuardImmutablePaths)
{
    for (size_t index = 0; index < IMMUTABLE_PATH_COUNT; ++index) {
        CHECK(IsImmutablePath(View(IMMUTABLE_PATHS[index])));
    }
    // 每个位置下面的一个文件也不能改动
    for (size_t index = 0; index < IMMUTABLE_PATH_COUNT; ++index) {
        char filePath[512];
        const int written = snprintf(filePath, sizeof(filePath), "%s/file", IMMUTABLE_PATHS[index]);
        CHECK(written > 0 && static_cast<size_t>(written) < sizeof(filePath));
        CHECK(IsImmutablePath(View(filePath)));
    }
    // 路径里任何一段是 .ssh 都不能改动
    CHECK(IsImmutablePath(View("/home/user/.ssh/id_rsa")));
    CHECK(IsImmutablePath(View("/home/user/.ssh")));
    // 启动脚本链接目录里名字带本程序名字的也不能改动
    CHECK(IsImmutablePath(View("/etc/rc.d/S99openwrt-mcp")));
    CHECK(IsImmutablePath(View("/etc/rc.d/K99openwrt-mcp")));
    CHECK(!IsImmutablePath(View("/etc/rc.d/S20dnsmasq")));
    // 别的服务的启动链接本来就允许改动
    CHECK(!IsImmutablePath(View("/etc/rc.d/S30other-service")));
    // 普通的配置目录和文件可以改动
    CHECK(!IsImmutablePath(View("/etc/config/network")));
    CHECK(!IsImmutablePath(View("/etc/config")));
    CHECK(!IsImmutablePath(View("/root/dev/a")));
    CHECK(!IsImmutablePath(View("/root/dev")));
    CHECK(!IsImmutablePath(View("/usr/bin/tool")));
}
