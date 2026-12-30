// 备份归档解析与路径过滤：解析 tar -tzf 列表并判断哪些路径允许恢复。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"

namespace Platform {

// 备份里的一个文件；path 没有开头的 '/'，例如 "etc/config/network"
struct BackupEntry { Base::TextView path; bool isAllowed; const char* reason; };

// 解析 "tar -tzf" 的输出。目录行（以 '/' 结尾）跳过，去掉开头的 "./"。
// 绝对路径、空段、"." 段、".." 段、控制字符、超过 512 字节、超过 4000 个文件时返回 INVALID_ARGUMENT "the backup contains an unsafe path"
[[nodiscard]] Base::Status ParseBackupList(Base::Arena& arena, Base::TextView listing, Base::Array<BackupEntry>& entries);

// 一个路径能不能恢复。只允许 "etc/" 下的文件；Policy::IsImmutablePath("/" + path) 为 true 时不允许，reason 为 "protected"；
// 不在 "etc/" 下时 reason 为 "outside /etc"；"etc/rc.local"、"etc/crontabs/"、"etc/init.d/"、"etc/rc.button/"、"etc/hotplug.d/"、"etc/uci-defaults/"、"etc/profile" 和 "etc/profile.d/" 下的不允许，reason 为 "runs commands"；"etc/board.json"、"etc/openwrt_release"、"etc/openwrt_version"、"etc/os-release" 不允许，reason 为 "device identity"
bool IsRestorablePath(Base::Arena& arena, Base::TextView path, const char*& reason);

}
