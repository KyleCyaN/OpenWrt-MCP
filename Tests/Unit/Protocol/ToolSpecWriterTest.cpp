// 工具清单序列化单元测试：验证只读与危险工具的 JSON 键顺序与注解字段。
// SPDX-License-Identifier: GPL-3.0-only

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Json/JsonWriter.h"
#include "Protocol/ToolSpecWriter.h"
#include "Support/TestFramework.h"
#include "Tools/Tool.h"

namespace {

// 测试用空处理函数
Base::Status DummyHandler(Tools::ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    (void)context;
    (void)arguments;
    (void)result;
    return Base::Status::Ok();
}

}

TEST_CASE(WriteToolSpecReadOnlyTool)
{
    const Tools::ToolSpec spec = {
        "system_info",
        "System Info",
        "Read system summary",
        "{\"type\":\"object\",\"properties\":{}}",
        Tools::RiskLevel::READ_ONLY,
        nullptr,
        DummyHandler
    };

    Base::Arena arena(4096, 65536);
    Base::TextBuffer buffer(arena, 8192);
    Json::JsonWriter writer(buffer);
    Protocol::WriteToolSpec(writer, spec);
    CHECK(writer.Finish().IsOk());

    const char* text = nullptr;
    CHECK(buffer.ToCString(text).IsOk());
    CHECK(text != nullptr);
    if (text == nullptr) {
        return;
    }

    CHECK_TEXT(
        "{\"name\":\"system_info\",\"title\":\"System Info\",\"description\":\"Read system summary\","
        "\"inputSchema\":{\"type\":\"object\",\"properties\":{}},"
        "\"annotations\":{\"readOnlyHint\":true,\"destructiveHint\":false}}",
        text
    );
}

TEST_CASE(WriteToolSpecDangerousTool)
{
    const Tools::ToolSpec spec = {
        "system_reboot",
        "System Reboot",
        "Reboot the device",
        "{\"type\":\"object\",\"properties\":{\"delay\":{\"type\":\"integer\"}}}",
        Tools::RiskLevel::DANGEROUS,
        nullptr,
        DummyHandler
    };

    Base::Arena arena(4096, 65536);
    Base::TextBuffer buffer(arena, 8192);
    Json::JsonWriter writer(buffer);
    Protocol::WriteToolSpec(writer, spec);
    CHECK(writer.Finish().IsOk());

    const char* text = nullptr;
    CHECK(buffer.ToCString(text).IsOk());
    CHECK(text != nullptr);
    if (text == nullptr) {
        return;
    }

    CHECK_TEXT(
        "{\"name\":\"system_reboot\",\"title\":\"System Reboot\",\"description\":\"Reboot the device\","
        "\"inputSchema\":{\"type\":\"object\",\"properties\":{\"delay\":{\"type\":\"integer\"}}},"
        "\"annotations\":{\"readOnlyHint\":false,\"destructiveHint\":true}}",
        text
    );
}
