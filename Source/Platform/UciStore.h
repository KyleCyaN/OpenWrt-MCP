// UCI 配置读取：把 UCI 配置文件及其未提交的改动复制到 Arena。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"

#include <stddef.h>

namespace Platform {

// UCI 目录：已保存的配置和未提交的改动
struct UciDirectories { const char* config; const char* pending; };

// 系统目录 /etc/config 和 /tmp/.uci
extern const UciDirectories SYSTEM_UCI_DIRECTORIES;

// 一个选项；普通选项 valueCount 为 1，列表 isList 为 true
struct UciOption { Base::TextView name; const Base::TextView* values; size_t valueCount; bool isList; };

// 一个配置节；匿名节 name 为 libuci 生成的名字
struct UciSection { Base::TextView name; Base::TextView type; bool isAnonymous; const UciOption* options; size_t optionCount; };

// 一个配置文件
struct UciPackage { Base::TextView name; const UciSection* sections; size_t sectionCount; };

// 一条未提交的改动；operation 为 add、remove、set、rename、reorder、add_list、del_list；option 和 value 可以为空
struct UciChange { const char* operation; Base::TextView section; Base::TextView option; Base::TextView value; };

// 配置名是否合法：1 到 64 个字母、数字、'_'、'-'
bool IsValidUciName(Base::TextView name);

// 读取一个配置；includePending 为 true 时合并未提交的改动。所有内容都复制到 arena
[[nodiscard]] Base::Status ReadUciPackage(Base::Arena& arena, const UciDirectories& directories, Base::TextView name, bool includePending, UciPackage& package);

// 按名字升序列出所有配置名
[[nodiscard]] Base::Status ListUciPackages(Base::Arena& arena, const UciDirectories& directories, Base::Array<Base::TextView>& names);

// 读取一个配置的未提交改动；没有改动时 changes 不变
[[nodiscard]] Base::Status ReadUciChanges(Base::Arena& arena, const UciDirectories& directories, Base::TextView name, Base::Array<UciChange>& changes);

// 在节里找选项，返回第一个值；没有时返回 {nullptr, 0}
Base::TextView FindUciValue(const UciSection& section, const char* optionName);

}
