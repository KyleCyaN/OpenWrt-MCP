// 工具接口：描述单个工具的元信息、风险等级与处理函数；本文件只做声明，不含实现。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextView.h"

#include <stddef.h>
#include <stdint.h>

// JSON 类型由 R1-03 实现，这里只做前向声明，不包含任何 Json 头文件
namespace Json {
class JsonValue;
class JsonWriter;
}

// 改动类工具使用的授权闸门，定义在 Policy/ToolGuard.h
namespace Policy {
class ToolGuard;
}

namespace Tools {

// 工具风险等级：从只读、可恢复到需要授权、危险
enum class RiskLevel { READ_ONLY, RECOVERABLE, NEEDS_GRANT, DANGEROUS };

// 工具调用上下文
struct ToolContext {
    Base::Arena& arena;
    Base::TextView clientName;
    // deadlineMs 是 CLOCK_MONOTONIC 的毫秒时刻
    int64_t deadlineMs;
    // 改动类工具使用的授权范围；只读工具不使用
    Policy::ToolGuard* guard = nullptr;
};

// 工具处理函数：成功时向 result 写入恰好一个 JSON 对象；
// 失败时返回的 message 会显示给 AI，不得含密钥
using ToolHandler = Base::Status (*)(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result);

// 可用性检查：isAvailable 为 nullptr 表示总是可用
using AvailabilityCheck = bool (*)();

// 单个工具的静态描述
struct ToolSpec {
    const char* name;
    const char* title;
    const char* description;
    // inputSchema 是单行合法 JSON
    const char* inputSchema;
    RiskLevel risk;
    AvailabilityCheck isAvailable;
    ToolHandler handler;
};

// TOOL_CATALOG 由 CMake 生成，按 name 排序
// 每个工具文件的写法是：
// namespace Tools::SystemInfo { extern const ToolSpec SPEC; const ToolSpec SPEC = { ... }; }
// 文件名 SystemInfo.cpp 对应工具名 system_info
extern const ToolSpec* const TOOL_CATALOG[];
extern const size_t TOOL_COUNT;

}
