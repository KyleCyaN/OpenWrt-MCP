// 授权范围：用户在 /etc/config/openwrt-mcp 里写下的允许范围，以及改动类工具使用的闸门。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Array.h"
#include "Base/TextView.h"

#include <stddef.h>

namespace Policy {

// 用户在 /etc/config/openwrt-mcp 里写下的授权范围；没有写时数组为空，也就是不允许
struct ToolGrants {
    // 允许写入文件和部署程序的目录（选项 write_path）
    const Base::Array<Base::TextView>* writePaths;
    // 允许运行程序的目录（选项 run_path）
    const Base::Array<Base::TextView>* runPaths;
    // 默认拒绝、由用户放开的服务名（选项 allow_service）
    const Base::Array<Base::TextView>* services;
    // 允许调用的 ubus 方法，形如 "对象 方法"（选项 allow_ubus）
    const Base::Array<Base::TextView>* ubusMethods;
    // 允许探测的公网地址或域名，"*" 表示全部（选项 probe_target）
    const Base::Array<Base::TextView>* probeTargets;
};

// 会改变设备状态的工具通过它得到授权范围、状态目录，并写审计日志
class ToolGuard {
public:
    virtual ~ToolGuard() {}
    // 当前的授权范围
    virtual const ToolGrants& Grants() const = 0;
    // 保存确认码、待确认改动等状态文件的目录
    virtual const char* StateDirectory() const = 0;
    // 记录一次改动的内容；detail 必须已经遮蔽
    virtual void RecordDetail(const char* toolName, Base::TextView clientName, Base::TextView detail) = 0;
};

// grants 不为空并且里面有完全相同的一项
bool HasGrant(const Base::Array<Base::TextView>* grants, Base::TextView value);

// realPath 是否在某个授权目录里面（按路径的段比较，目录本身不算）；授权目录必须是规范的绝对路径，"/" 和不规范的写法一律忽略
bool IsUnderGrantedPath(const Base::Array<Base::TextView>* paths, Base::TextView realPath);

// 是否是规范的绝对路径：以 '/' 开头，不以 '/' 结尾，没有空段、"."、".." 和控制字符，长度 2 到 4095
bool IsNormalizedPath(Base::TextView path);

// 任何工具都不能改动的位置：本程序、它的配置、授权、快照和状态，密码文件，SSH 密钥，以及 IsProtectedPath 的全部位置
bool IsImmutablePath(Base::TextView realPath);

}
