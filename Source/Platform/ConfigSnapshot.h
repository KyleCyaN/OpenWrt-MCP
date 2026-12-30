// 配置快照：改动配置之前把选中的配置文件复制到快照目录，并清理过旧的快照。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"

#include <stddef.h>
#include <stdint.h>

namespace Platform {

// 配置快照的根目录 /etc/openwrt-mcp/snapshots；重启后仍然保留
extern const char* const SNAPSHOT_ROOT;

// 一份快照；id 形如 "20261228-100000-1a2b3c4d"，path 是快照目录
struct ConfigSnapshot { Base::TextView id; Base::TextView path; size_t fileCount; };

// 改动配置之前复制 configNames 指定的配置文件；不存在的配置跳过；最多保留最近 10 份，更早的删除。
// 名字不合法或为 openwrt-mcp 时返回 INVALID_ARGUMENT
[[nodiscard]] Base::Status CreateConfigSnapshot(Base::Arena& arena, const char* snapshotRoot, const char* configDirectory, const Base::Array<Base::TextView>& configNames, int64_t nowSeconds, ConfigSnapshot& snapshot);

}
