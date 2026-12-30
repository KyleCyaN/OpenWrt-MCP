// ssh 命令行参数构造：生成连接单台路由器并启动 openwrt-mcp stdio 的参数数组。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"

#include <stdint.h>

namespace Server {

// 生成连接一台路由器的 ssh 参数；target 是 user@ip，必须来自 Address::FormatTarget
[[nodiscard]] Base::Status BuildSshArguments(
    Base::Arena& arena,
    Base::TextView sshProgram,
    Base::TextView target,
    uint16_t port,
    Base::Array<Base::TextView>& arguments);

}
