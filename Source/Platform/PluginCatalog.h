// 插件目录：解析 Plugins 目录的 JSON 描述文件，得到插件描述并全部复制到 Arena。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"

#include <stddef.h>
#include <stdint.h>

namespace Platform {

// 一个默认端口；protocol 为 "tcp"、"udp" 或 "both"
struct PluginPort { uint16_t port; Base::TextView protocol; Base::TextView purpose; };

// 一个插件的描述，来自 Plugins 目录的 JSON 文件；isVerified 表示名字已和插件的公开源码核对
struct PluginDescriptor {
    // 插件标识，小写
    Base::TextView id;
    // 插件显示名
    Base::TextView title;
    // 插件分类：proxy、dns、adblock、qos、monitor、multiwan、vpn、tunnel、ddns、container、download、share 之一
    Base::TextView category;
    // 启动脚本名
    Base::Array<Base::TextView> services;
    // UCI 配置名
    Base::Array<Base::TextView> configs;
    // 软件包名
    Base::Array<Base::TextView> packages;
    // 进程名
    Base::Array<Base::TextView> processes;
    // 命令行里用来识别插件的路径片段
    Base::Array<Base::TextView> commandMarkers;
    // 日志文件路径
    Base::Array<Base::TextView> logFiles;
    // 默认端口
    Base::Array<PluginPort> ports;
    // 名字是否已和插件的公开源码核对
    bool isVerified;
    // 建立空的描述，各数组绑定到 arena
    explicit PluginDescriptor(Base::Arena& arena);
};

// 构建时由 Cmake/PluginCatalog.cmake 生成：每一项是 Plugins 目录下一个文件的内容
extern const char* const PLUGIN_DOCUMENTS[];
// 内置描述文件的个数
extern const size_t PLUGIN_DOCUMENT_COUNT;

// 解析一个文件 {"plugins":[...]}，把描述加到 plugins 后面；文本复制到 arena
[[nodiscard]] Base::Status ParsePluginDocument(Base::Arena& arena, Base::TextView documentJson, Base::Array<PluginDescriptor*>& plugins);

// 解析全部内置描述，按 id 升序
[[nodiscard]] Base::Status LoadPluginCatalog(Base::Arena& arena, Base::Array<PluginDescriptor*>& plugins);

}
