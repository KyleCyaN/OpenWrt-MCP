// 服务动作控制：校验服务名、区分禁止与敏感服务，并安全执行 init 脚本。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"

#include <stdint.h>

namespace Platform {

// 对服务的动作
enum class ServiceAction { START, STOP, RESTART, RELOAD, ENABLE, DISABLE };

// 动作名：start、stop、restart、reload、enable、disable
const char* ServiceActionName(ServiceAction action);

// 服务名是否合法：1 到 64 个字母、数字、'_'、'-'、'.'，不以 '.' 或 '-' 开头
bool IsValidServiceName(Base::TextView name);

// 任何情况下都不能由工具操作的服务：openwrt-mcp、rpcd、ubus、boot、done、umount、sysctl、system
bool IsForbiddenService(Base::TextView name);

// 会断开连接、需要用户在 allow_service 里放开的服务：network、firewall、dropbear、sshd、uhttpd、nginx、wpad、netifd
bool IsSensitiveService(Base::TextView name);

// 执行 scriptDirectory 里的启动脚本；脚本必须是属于 root（或当前用户）的普通文件，组和其他人不可写。output 是合并后的标准输出和标准错误，未遮蔽
[[nodiscard]] Base::Status RunServiceAction(const char* scriptDirectory, Base::TextView name, ServiceAction action, int64_t deadlineMs, Base::TextBuffer& output, int& exitCode);

}
