// 状态实现的细节。
// SPDX-License-Identifier: GPL-3.0-only

#include "Base/Status.h"

namespace Base {

namespace {
// 空消息使用的共享常量字符串
const char* const EMPTY_MESSAGE = "";
}

bool Status::IsOk() const
{
    return code == StatusCode::OK;
}

Status Status::Ok()
{
    Status result;
    result.code = StatusCode::OK;
    result.message = EMPTY_MESSAGE;
    return result;
}

Status Status::Fail(StatusCode statusCode, const char* failureMessage)
{
    Status result;
    result.code = statusCode;
    result.message = failureMessage != nullptr ? failureMessage : EMPTY_MESSAGE;
    return result;
}

}
