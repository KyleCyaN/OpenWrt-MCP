// 跨平台主机环境接口：提供主机名解析、系统 ssh 查找、命令行参数读取与程序文件检查。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"

namespace Platform {

// 把主机名解析成 IP 文本（IPv4 点分十进制，IPv6 可以带 %区域），保持系统给的顺序，去掉重复，最多 16 个。
// 调用者必须先检查过主机名。没有结果返回 NOT_FOUND "host name not found"
[[nodiscard]] Base::Status ResolveHost(Base::Arena& arena, Base::TextView host, Base::Array<Base::TextView>& addresses);
// 系统 ssh 程序的完整路径；没有返回 NOT_FOUND "ssh client not found"
[[nodiscard]] Base::Status FindSystemSsh(Base::Arena& arena, Base::TextView& program);
// 取本进程的命令行参数（不含程序自己），转成 UTF-8
[[nodiscard]] Base::Status ReadArguments(Base::Arena& arena, int argumentCount, char** argumentValues, Base::Array<Base::TextView>& arguments);
// 路径是不是绝对路径并且文件存在（不是文件夹）
bool IsProgramFile(Base::Arena& arena, Base::TextView path);

}
