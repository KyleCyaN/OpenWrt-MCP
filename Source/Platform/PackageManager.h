// 软件包数据库读取：读取 opkg 与 apk 的本地数据库，列出已安装的软件包与文件。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"

#include <stddef.h>
#include <stdint.h>

namespace Platform {

// 本地软件包数据库的格式
enum class PackageFormat { NONE, OPKG, APK };

// 数据库位置；infoDirectory 只用于 OPKG，存放 <包名>.list 和 <包名>.control
struct PackageSource { PackageFormat format; const char* databasePath; const char* infoDirectory; };

// 一个已安装的软件包；没有的字段长度为 0；installedBytes 未知时为 -1；dependencies 是数据库里的原文
struct PackageInfo { Base::TextView name; Base::TextView version; Base::TextView architecture; Base::TextView description; Base::TextView dependencies; int64_t installedBytes; };

// 按设备上实际存在的数据库选择，不看系统版本号
PackageSource DetectPackageSource();

// 列出名字包含 nameFilter（忽略大小写，空表示全部）的软件包；最多放入 maximumCount 个，totalCount 为匹配总数
[[nodiscard]] Base::Status ListPackages(Base::Arena& arena, const PackageSource& source, Base::TextView nameFilter, size_t maximumCount, Base::Array<PackageInfo>& packages, size_t& totalCount);

// 按完整名字查找；没有安装时返回 Ok 且 found 为 false
[[nodiscard]] Base::Status FindPackage(Base::Arena& arena, const PackageSource& source, Base::TextView name, bool& found, PackageInfo& package);

// 列出一个软件包安装的文件（绝对路径）；没有安装时返回 NOT_FOUND
[[nodiscard]] Base::Status ListPackageFiles(Base::Arena& arena, const PackageSource& source, Base::TextView name, size_t maximumCount, Base::Array<Base::TextView>& files, size_t& totalCount);

// 查找绝对路径属于哪个软件包；没有时返回 Ok 且 found 为 false
[[nodiscard]] Base::Status FindFileOwner(Base::Arena& arena, const PackageSource& source, Base::TextView path, bool& found, Base::TextView& packageName);

}
