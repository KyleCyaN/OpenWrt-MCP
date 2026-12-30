// 连接失败说明：把 ssh 错误输出和退出码翻译成给 AI 和用户看的英文提示。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/TextBuffer.h"
#include "Base/TextView.h"

#include <stdint.h>

namespace Server {

// 一次连接失败的情况
struct ConnectionFailure {
    // ssh 标准错误的最后一段
    Base::TextView errorText;
    // 程序自己记录的原因，没有时长度为 0
    Base::TextView reason;
    // ssh 是否自己退出，以及退出码
    bool hasExitCode;
    int exitCode;
    // 连接是否曾经成功
    bool wasOnline;
    // user@ip、ip、端口
    Base::TextView target;
    Base::TextView host;
    uint16_t port;
};

// 写出给 AI 和用户看的说明与解决办法（英文，可见 ASCII）
void DescribeConnectionFailure(const ConnectionFailure& failure, Base::TextBuffer& message);

}
