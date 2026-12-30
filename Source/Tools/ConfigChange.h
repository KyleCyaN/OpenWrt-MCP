// 配置改动的共同流程：校验、对比、确认码、快照、审计与带自动回滚的应用。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Platform/UciRollback.h"
#include "Platform/UciStore.h"
#include "Tools/Tool.h"
#include "Tools/ToolSupport.h"

namespace Tools {

// 测试时替换系统目录和 ubus；directories 为空时使用系统目录
struct ConfigChangeEnvironment {
    const Platform::UciDirectories* directories;
    const char* snapshotRoot;
    Platform::UbusCall ubusCall;
    void* ubusContext;
};

// 一次配置改动；warnings 和 environment 可以为空，environment 为空时使用真正的设备
struct ConfigChangeRequest {
    const char* toolName;
    const Base::Array<Platform::UciEdit>* edits;
    const Base::Array<Base::TextView>* warnings;
    int rollbackSeconds;
    Base::TextView confirmCode;
    const ConfigChangeEnvironment* environment;
};

// 配置改动的共同流程：检查、对比、确认码、快照、审计、带自动回滚的应用。向 result 写入完整的结果对象，包括 notice。
// 第一次调用只写对比和确认码；带确认码时写 handle 和确认截止时间，之后必须调用 uci_confirm
[[nodiscard]] Base::Status RunConfigChange(ToolContext& context, const ConfigChangeRequest& request, Json::JsonWriter& result);

// 读取共同的参数 rollback_seconds（30 到 600，默认 60）和 confirm_code
[[nodiscard]] Base::Status ReadConfigChangeArguments(const ToolArguments& arguments, int& rollbackSeconds, Base::TextView& confirmCode);

// 本机能不能自动回滚；用作这些工具的 isAvailable
bool IsConfigChangeAvailable();

}
