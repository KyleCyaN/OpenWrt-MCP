// 命令行构造：按 Windows 规则转义参数，拼接 CreateProcessW 使用的命令行。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"

namespace Process {

// 按 CommandLineToArgvW 的规则拼命令行；第一个参数是程序。结果可写，以 0 结尾
[[nodiscard]] Base::Status BuildCommandLine(Base::Arena& arena, const Base::Array<Base::TextView>& arguments, wchar_t*& commandLine);

}
