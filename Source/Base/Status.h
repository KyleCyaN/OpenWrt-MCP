// 状态码与状态结果：同时携带错误码与英文说明文本。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <stddef.h>

namespace Base {

// 操作结果码
enum class StatusCode { OK, INVALID_ARGUMENT, NOT_FOUND, PERMISSION_DENIED, TIMED_OUT, TOO_LARGE, UNAVAILABLE, INTERNAL };

// 操作结果：message 指向常量字符串或 Arena 内的文本，本结构不拥有它。
struct Status {
    StatusCode code;
    const char* message;

    // 是否成功
    bool IsOk() const;

    // 成功结果，message 为空字符串
    static Status Ok();

    // 失败结果，failureMessage 为空指针时 message 为空字符串
    static Status Fail(StatusCode statusCode, const char* failureMessage);
};

}
