// 脱敏：识别并遮蔽文本里的密码、密钥、令牌和带账号的地址。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"

#include <stddef.h>

namespace Policy {

// 遮蔽后写入的文本
extern const char* const REDACTED_TEXT;

// 名字是否表示密码、密钥、令牌一类的内容；name 可以带点号前缀，只看最后一段
bool IsSecretName(Base::TextView name);

// 遮蔽一段自由文本（日志、命令行、文件内容、防火墙规则）里的密码、密钥、令牌和带账号的地址；
// 没有要遮蔽的内容时 result 就是 text，不复制；否则 result 指向 arena
[[nodiscard]] Base::Status RedactText(Base::Arena& arena, Base::TextView text, Base::TextView& result);

// 遮蔽一个有名字的值：名字表示密码且值不为空时 result 为 REDACTED_TEXT，否则按 RedactText 处理
[[nodiscard]] Base::Status RedactNamedValue(Base::Arena& arena, Base::TextView name, Base::TextView value, Base::TextView& result);

// 把命令行参数遮蔽后用空格连接成一行，最多 maxBytes 字节，超出时截短；"--password x" 和 "-p x" 里的 x 会被遮蔽
[[nodiscard]] Base::Status RedactCommandLine(Base::Arena& arena, const Base::Array<Base::TextView>& arguments, size_t maxBytes, Base::TextView& result);

}
