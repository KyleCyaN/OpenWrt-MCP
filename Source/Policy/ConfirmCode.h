// 一次性确认码：绑定工具名与该次调用的全部参数和设备状态，保存在状态目录里，过期或用过一次就作废。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Status.h"
#include "Base/TextView.h"

#include <stddef.h>
#include <stdint.h>

namespace Policy {

// 确认码的字符数和有效期
const size_t CONFIRM_CODE_LENGTH = 10;
const int64_t CONFIRM_LIFETIME_MS = 300000;

// 一次性确认码：绑定工具名和 boundText（参数加当时的设备状态），过期或用过一次就作废。
// 保存在状态目录里，所以换一个 SSH 连接或 HTTP 连接也能使用
class ConfirmCodeStore {
public:
    explicit ConfirmCodeStore(const char* stateDirectory);
    // 生成确认码，code 以 0 结尾
    [[nodiscard]] Base::Status Issue(const char* toolName, Base::TextView boundText, int64_t nowMs, char (&code)[CONFIRM_CODE_LENGTH + 1]);
    // 使用确认码；不存在、过期、已用过、或内容不同时返回 PERMISSION_DENIED，确认码同时作废
    [[nodiscard]] Base::Status Consume(const char* toolName, Base::TextView boundText, Base::TextView code, int64_t nowMs);

private:
    // 保存确认码状态文件的目录
    const char* directory;
};

}
