// 随机填充：从系统随机源读取密码学安全的随机字节。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Status.h"

#include <stddef.h>
#include <stdint.h>

namespace Base {

// 用系统随机源填满 output，长度 0 时直接成功；随机源不可用时返回 UNAVAILABLE
[[nodiscard]] Status FillRandom(uint8_t* output, size_t length);

}
