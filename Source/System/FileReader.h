// 文件读取：把普通文件的全部内容读进文本缓冲。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Status.h"
#include "Base/TextBuffer.h"

namespace System {

// 读取 path 指向的普通文件并追加到 content；
// 不存在返回 NOT_FOUND，无权限返回 PERMISSION_DENIED，不是普通文件返回 INVALID_ARGUMENT，
// 超出缓冲上限时返回 TOO_LARGE 且已读部分保留
[[nodiscard]] Base::Status ReadFile(const char* path, Base::TextBuffer& content);

}
