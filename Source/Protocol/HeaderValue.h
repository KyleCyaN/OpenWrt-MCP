// 请求头取值解码：识别 "=?base64?<数据>?=" 形式并解码，其余原样返回。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextView.h"

namespace Protocol {

// 解码请求头取值：以 "=?base64?" 开头并以 "?=" 结尾时解码中间部分，结果放在请求内存池；
// 否则原样返回。Base64 不合法时返回 INVALID_ARGUMENT 与 "invalid base64 header value"。
[[nodiscard]] Base::Status DecodeHeaderValue(Base::Arena& arena, Base::TextView headerValue, Base::TextView& decodedValue);

}
