// 宽字符编码转换：在 UTF-8 与 Windows UTF-16 之间互相转换。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextView.h"

namespace Text {

// UTF-8 转 UTF-16，结果以 0 结尾；不合法的 UTF-8 或含 0 字节返回 INVALID_ARGUMENT "invalid UTF-8 text"
[[nodiscard]] Base::Status ToWide(Base::Arena& arena, Base::TextView text, wchar_t*& wideText);

// UTF-16（以 0 结尾）转 UTF-8；不合法时返回 INVALID_ARGUMENT "invalid UTF-16 text"
[[nodiscard]] Base::Status ToUtf8(Base::Arena& arena, const wchar_t* wideText, Base::TextView& text);

}
