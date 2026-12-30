// 多线路状态：把 ubus 对象 mwan3 的 status 回复整理成报告。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextView.h"

namespace Json {
class JsonWriter;
}

namespace Platform {

// 把 {"section":"interfaces"} 和 {"section":"policies"} 两次调用的回复写成一个 JSON 对象的若干成员：
// interfaces、totalInterfaces、policiesAvailable、policies、totalPolicies、truncated。
// 调用时 result 必须位于对象内部。接口回复无法解析时返回 UNAVAILABLE，且什么都不写；
// 策略回复可以为空或无法解析，此时 policiesAvailable 为 false
[[nodiscard]] Base::Status WriteMultiwanStatus(Base::Arena& arena, Base::TextView interfacesReply, Base::TextView policiesReply,
    Json::JsonWriter& result);

}
