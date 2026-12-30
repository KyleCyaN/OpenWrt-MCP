// 工具接口头文件的单元测试：核对 ToolSpec 各字段与函数指针。
// SPDX-License-Identifier: GPL-3.0-only
#include "Tools/Tool.h"

#include "Support/TestFramework.h"

#include <string.h>

using Base::Status;
using Base::StatusCode;
using Base::TextView;
using Tools::RiskLevel;
using Tools::ToolContext;
using Tools::ToolSpec;

namespace {
// 静态处理函数：总是返回 NOT_FOUND；Json 类型不完整，这里不调用
Status MissingHandler(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    (void)context;
    (void)arguments;
    (void)result;
    return Status::Fail(StatusCode::NOT_FOUND, "missing");
}

// 被测的工具描述，isAvailable 为 nullptr 表示总是可用
const ToolSpec SAMPLE_SPEC = {
    "sample_tool",
    "Sample Tool",
    "Sample description",
    "{\"type\":\"object\"}",
    RiskLevel::READ_ONLY,
    nullptr,
    &MissingHandler,
};
}

TEST_CASE(ToolSpecFields)
{
    CHECK_TEXT("sample_tool", SAMPLE_SPEC.name);
    CHECK_TEXT("Sample Tool", SAMPLE_SPEC.title);
    CHECK_TEXT("Sample description", SAMPLE_SPEC.description);
    CHECK_TEXT("{\"type\":\"object\"}", SAMPLE_SPEC.inputSchema);
    CHECK(SAMPLE_SPEC.risk == RiskLevel::READ_ONLY);
    CHECK(SAMPLE_SPEC.isAvailable == nullptr);
    CHECK(SAMPLE_SPEC.handler != nullptr);
}

TEST_CASE(ToolSpecHandlerFunction)
{
    CHECK(SAMPLE_SPEC.handler == &MissingHandler);
}
