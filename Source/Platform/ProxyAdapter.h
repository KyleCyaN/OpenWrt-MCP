// 代理插件的开关和模式读取：支持 passwall、passwall2、openclash、ssr-plus。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Platform/UciRollback.h"
#include "Platform/UciStore.h"

#include <stddef.h>

namespace Platform {

// 一个受支持的代理插件；pluginId 是插件目录里的 id
struct ProxyPlugin {
    const char* pluginId;
    const char* serviceName;
    const char* configName;
    const char* sectionType;
    const char* sectionName;
    const char* switchOption;
    const char* offValue;
    const char* modeOption;
};

// 受支持的代理插件列表
extern const ProxyPlugin PROXY_PLUGINS[];
// 受支持的代理插件数量
extern const size_t PROXY_PLUGIN_COUNT;

// 按插件 id 查找，没有时返回 nullptr
const ProxyPlugin* FindProxyPlugin(Base::TextView pluginId);

// 一个插件配置里的状态；hasConfig 为 false 时其他没有意义。mode 只在值只含小写字母、数字、'-'、'_' 且不超过 32 字节时返回，否则为空
struct ProxyConfigState {
    bool hasConfig;
    bool isEnabled;
    bool canEnable;
    Base::TextView mode;
    Base::TextView section;
};

// 读取已保存的配置（不合并未提交的改动）；没有这个配置时返回 Ok 且 hasConfig 为 false
[[nodiscard]] Base::Status ReadProxyConfig(Base::Arena& arena, const UciDirectories& directories, const char* stateDirectory, const ProxyPlugin& plugin, ProxyConfigState& state);

// 生成打开或关闭这个插件的改动，追加到 edits；当前已是目标状态时不追加。
// 关闭 ssr-plus 时先把原来的 global_server 存进状态文件 "proxy-shadowsocksr"；打开时从这里取回，取不到或对应的节已不存在返回 UNAVAILABLE "choose a server in LuCI first"
[[nodiscard]] Base::Status BuildProxySwitch(Base::Arena& arena, const UciDirectories& directories, const char* stateDirectory, const ProxyPlugin& plugin, bool enable, Base::Array<UciEdit>& edits);

}
