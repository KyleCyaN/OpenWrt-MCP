// system_info 工具：读取设备型号、固件版本、CPU 架构、内核、运行时间、内存与包管理器。
// SPDX-License-Identifier: GPL-3.0-only

#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/UbusClient.h"
#include "System/Clock.h"
#include "System/FileReader.h"
#include "System/SystemReport.h"

#include <stddef.h>
#include <stdint.h>

namespace Tools::SystemInfo {

namespace {
// 参数检查与收集数据用的上限
const size_t ARGUMENTS_LIMIT = 1024;
const size_t REPLY_LIMIT = 65536;
const size_t RELEASE_LIMIT = 16384;

// 内存池的块大小
const size_t SMALL_CHUNK_BYTES = 1024;
const size_t REPLY_CHUNK_BYTES = 4096;

// ubus 单次调用的超时时间，超过剩余期限时用剩余期限
const int UBUS_TIMEOUT_MS = 3000;

// 输入检查的英文说明
const char* const NO_ARGUMENTS_MESSAGE = "system_info takes no arguments";
const char* const DEADLINE_REACHED_MESSAGE = "deadline reached";

// 系统信息 release 文件
const char* const OPENWRT_RELEASE_PATH = "/etc/openwrt_release";

// ubus 对象与方法
const char* const UBUS_SYSTEM_OBJECT = "system";
const char* const UBUS_BOARD_METHOD = "board";
const char* const UBUS_INFO_METHOD = "info";

// 空对象的文本
const char* const EMPTY_OBJECT_TEXT = "{}";

// 取 3000 毫秒与剩余期限中较小的一个；期限已到时返回 false
bool RemainingTimeout(int64_t deadlineMs, int& timeoutMs)
{
    const int64_t remainingMs = deadlineMs - System::MonotonicMs();
    if (remainingMs <= 0) {
        return false;
    }
    timeoutMs = remainingMs < static_cast<int64_t>(UBUS_TIMEOUT_MS) ? static_cast<int>(remainingMs) : UBUS_TIMEOUT_MS;
    return true;
}

// 工具处理函数：检查参数，收集系统数据并写出报告
Base::Status HandleSystemInfo(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    // 参数对象必须是空对象：把参数写进一个很小的缓冲，内容不是 {} 就拒绝
    Base::Arena argumentsArena(SMALL_CHUNK_BYTES, ARGUMENTS_LIMIT * 2);
    Base::TextBuffer argumentsBuffer(argumentsArena, ARGUMENTS_LIMIT);
    Json::JsonWriter argumentsWriter(argumentsBuffer);
    if (!arguments.WriteTo(argumentsWriter).IsOk()) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, NO_ARGUMENTS_MESSAGE);
    }
    if (!argumentsWriter.Finish().IsOk()) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, NO_ARGUMENTS_MESSAGE);
    }
    if (!argumentsBuffer.View().Equals(Base::TextView::FromCString(EMPTY_OBJECT_TEXT))) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, NO_ARGUMENTS_MESSAGE);
    }

    // 每次调用只保留一份较短的期限
    int timeoutMs = 0;
    if (!RemainingTimeout(context.deadlineMs, timeoutMs)) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, DEADLINE_REACHED_MESSAGE);
    }

    Base::TextView boardText = Base::TextView::FromCString("");
    Base::TextView infoText = Base::TextView::FromCString("");
    // 两份回复的缓冲必须活到报告写完，所以放在最外层
    Base::Arena boardArena(REPLY_CHUNK_BYTES, REPLY_LIMIT * 2);
    Base::Arena infoArena(REPLY_CHUNK_BYTES, REPLY_LIMIT * 2);
    Base::TextBuffer boardBuffer(boardArena, REPLY_LIMIT);
    Base::TextBuffer infoBuffer(infoArena, REPLY_LIMIT);

    // ubus 不可用时两份回复都留空，后续照常生成报告
    Platform::UbusClient client;
    if (client.Connect().IsOk()) {
        if (client.Call(UBUS_SYSTEM_OBJECT, UBUS_BOARD_METHOD, nullptr, timeoutMs, boardBuffer).IsOk()) {
            boardText = boardBuffer.View();
        }
        if (!RemainingTimeout(context.deadlineMs, timeoutMs)) {
            return Base::Status::Fail(Base::StatusCode::TIMED_OUT, DEADLINE_REACHED_MESSAGE);
        }
        if (client.Call(UBUS_SYSTEM_OBJECT, UBUS_INFO_METHOD, nullptr, timeoutMs, infoBuffer).IsOk()) {
            infoText = infoBuffer.View();
        }
    }

    // 读取 openwrt_release，失败时当作没有数据
    Base::Arena releaseArena(SMALL_CHUNK_BYTES, RELEASE_LIMIT * 2);
    Base::TextBuffer releaseBuffer(releaseArena, RELEASE_LIMIT);
    Base::TextView releaseText = Base::TextView::FromCString("");
    if (System::ReadFile(OPENWRT_RELEASE_PATH, releaseBuffer).IsOk()) {
        releaseText = releaseBuffer.View();
    }

    System::SystemReportInputs reportInputs;
    reportInputs.boardJson = boardText;
    reportInputs.infoJson = infoText;
    reportInputs.openwrtRelease = releaseText;
    reportInputs.packageManager = System::DetectPackageManager();
    return System::WriteSystemReport(reportInputs, result);
}
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "system_info",
    "System information",
    "Read the device model, firmware version, CPU architecture, kernel, uptime, memory and package manager. Call this first to learn what the device supports.",
    "{\"type\":\"object\",\"additionalProperties\":false}",
    RiskLevel::READ_ONLY,
    nullptr,
    &HandleSystemInfo,
};

}
