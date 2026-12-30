// 访问检查：按顺序核对 Host、路径、Origin、令牌、方法、类型与正文长度。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Policy/Policy.h"
#include "Transport/Http/HttpHeadParser.h"

#include <stddef.h>

namespace Transport {

// 正文上限
static const size_t MAX_BODY_BYTES = 1048576;

// 检查结果：httpStatus 为 0 表示通过；tokenRejected 表示令牌格式或内容不对
struct AccessResult {
    int httpStatus;
    bool tokenRejected;
};

// 按顺序检查，第一个不满足的条件决定结果
AccessResult CheckAccess(const Policy::ServerConfig& config, const HttpHead& head);

}
