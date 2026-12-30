// multiwan_status 工具：读取 mwan3 的接口状态、跟踪目标和分流策略。
// SPDX-License-Identifier: GPL-3.0-only

#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/MultiwanReport.h"
#include "Platform/UbusClient.h"
#include "Tools/ToolSupport.h"

#include <stddef.h>
#include <stdint.h>

namespace Tools::MultiwanStatus {

namespace {
// 内存池与回复上限
const size_t CHUNK_BYTES = 65536;
const size_t ARENA_LIMIT = 8388608;
const size_t REPLY_LIMIT = 1048576;

// 旧版本的 rpcd 脚本要逐个执行外部命令，给较长的超时
const int UBUS_TIMEOUT_MS = 10000;

const char* const MWAN3_PATHS[] = {"/usr/sbin/mwan3", nullptr};

const char* const UBUS_OBJECT = "mwan3";
const char* const UBUS_METHOD = "status";
const char* const INTERFACES_ARGUMENTS = "{\"section\":\"interfaces\"}";
const char* const POLICIES_ARGUMENTS = "{\"section\":\"policies\"}";

const char* const DEADLINE_REACHED_MESSAGE = "deadline reached";
const char* const UNAVAILABLE_MESSAGE = "mwan3 status is not available over ubus";

bool IsAvailable()
{
    return Tools::FindExecutable(MWAN3_PATHS) != nullptr;
}

// 调用一次 mwan3 status
Base::Status CallStatus(Platform::UbusClient& client, const char* argumentsJson, int64_t deadlineMs, Base::TextBuffer& reply)
{
    const int timeoutMs = Tools::RemainingTimeoutMs(deadlineMs, UBUS_TIMEOUT_MS);
    if (timeoutMs == 0) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, DEADLINE_REACHED_MESSAGE);
    }
    return client.Call(UBUS_OBJECT, UBUS_METHOD, argumentsJson, timeoutMs, reply);
}

Base::Status HandleMultiwanStatus(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    const Tools::ToolArguments toolArguments(context.arena, arguments);
    const Base::Status argumentStatus = toolArguments.AllowOnly(nullptr, 0);
    if (!argumentStatus.IsOk()) {
        return argumentStatus;
    }

    Base::Arena dataArena(CHUNK_BYTES, ARENA_LIMIT);
    Base::TextBuffer interfacesReply(dataArena, REPLY_LIMIT);
    Base::TextBuffer policiesReply(dataArena, REPLY_LIMIT);
    Platform::UbusClient client;
    if (!client.Connect().IsOk()) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, UNAVAILABLE_MESSAGE);
    }
    const Base::Status interfacesStatus = CallStatus(client, INTERFACES_ARGUMENTS, context.deadlineMs, interfacesReply);
    if (!interfacesStatus.IsOk()) {
        if (interfacesStatus.code == Base::StatusCode::TIMED_OUT) {
            return interfacesStatus;
        }
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, UNAVAILABLE_MESSAGE);
    }
    // 策略取不到时仍然返回接口状态
    Base::TextView policiesText = Base::TextView::FromCString("");
    if (CallStatus(client, POLICIES_ARGUMENTS, context.deadlineMs, policiesReply).IsOk()) {
        policiesText = policiesReply.View();
    }

    // 回复无法解析时什么都不能写，所以先在单独的缓冲里生成内容
    Base::TextBuffer body(dataArena, REPLY_LIMIT);
    Json::JsonWriter bodyWriter(body);
    bodyWriter.BeginObject();
    const Base::Status reportStatus = Platform::WriteMultiwanStatus(dataArena, interfacesReply.View(), policiesText, bodyWriter);
    if (!reportStatus.IsOk()) {
        return reportStatus;
    }
    Tools::WriteDataNotice(bodyWriter);
    bodyWriter.EndObject();
    const Base::Status bodyStatus = bodyWriter.Finish();
    if (!bodyStatus.IsOk()) {
        return bodyStatus;
    }
    result.Raw(body.View());
    return Base::Status::Ok();
}
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "multiwan_status",
    "Multi-WAN status",
    "Read the mwan3 multi-WAN state: each interface's status and online time, the latency and packet loss of its tracked targets, and the policies with the share of each interface.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{}}",
    RiskLevel::READ_ONLY,
    &IsAvailable,
    &HandleMultiwanStatus,
};

}
