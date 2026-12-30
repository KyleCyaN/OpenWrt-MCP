// DebugServerStop 单元测试。
// SPDX-License-Identifier: GPL-3.0-only
#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Policy/ToolGuard.h"
#include "System/Clock.h"
#include "Tools/Tool.h"

#include <stdlib.h>
#include <string.h>
#include <unistd.h>

namespace Tools::DebugServerStop {
extern const ToolSpec SPEC;
}

namespace {

class StubGuard : public Policy::ToolGuard {
public:
    explicit StubGuard(const char* stateDir) : stateDirectory(stateDir), grants{} {}
    const Policy::ToolGrants& Grants() const override { return grants; }
    const char* StateDirectory() const override { return stateDirectory; }
    void RecordDetail(const char*, Base::TextView, Base::TextView) override {}

    const char* stateDirectory;
    Policy::ToolGrants grants;
};

const Tools::ToolSpec* FindCatalogSpec(const char* name)
{
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        if (strcmp(Tools::TOOL_CATALOG[index]->name, name) == 0) {
            return Tools::TOOL_CATALOG[index];
        }
    }
    return nullptr;
}

}  // namespace

TEST_CASE(DebugServerStop_SpecAndErrors)
{
    const Tools::ToolSpec* spec = FindCatalogSpec("debug_server_stop");
    CHECK(spec != nullptr);
    if (spec == nullptr) {
        return;
    }
    CHECK_INT(static_cast<int64_t>(Tools::RiskLevel::RECOVERABLE), static_cast<int64_t>(spec->risk));

    Json::JsonDocument schemaDoc;
    CHECK(schemaDoc.Parse(Base::TextView::FromCString(spec->inputSchema)).IsOk());

    char tempTemplate[] = "/tmp/openwrt-mcp-dbgstop-XXXXXX";
    char* stateDir = mkdtemp(tempTemplate);
    CHECK(stateDir != nullptr);
    if (stateDir == nullptr) {
        return;
    }

    // 格式不对的编号 -> INVALID_ARGUMENT
    {
        Base::Arena arena(8192, 65536);
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString("{\"sessionId\":\"INVALID_HEX\"}")).IsOk());
        Base::TextBuffer out(arena, 262144);
        Json::JsonWriter writer(out);
        StubGuard guard(stateDir);
        Tools::ToolContext ctx{arena, Base::TextView::FromCString("test"), System::MonotonicMs() + 5000, &guard};
        Base::Status status = spec->handler(ctx, doc.Root(), writer);
        CHECK_INT(static_cast<int64_t>(Base::StatusCode::INVALID_ARGUMENT), static_cast<int64_t>(status.code));
    }

    // 没有 guard -> PERMISSION_DENIED
    {
        Base::Arena arena(8192, 65536);
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString("{\"sessionId\":\"0123456789abcdef\"}")).IsOk());
        Base::TextBuffer out(arena, 262144);
        Json::JsonWriter writer(out);
        Tools::ToolContext ctx{arena, Base::TextView::FromCString("test"), System::MonotonicMs() + 5000, nullptr};
        Base::Status status = spec->handler(ctx, doc.Root(), writer);
        CHECK_INT(static_cast<int64_t>(Base::StatusCode::PERMISSION_DENIED), static_cast<int64_t>(status.code));
    }

    // 未知编号 -> NOT_FOUND
    {
        Base::Arena arena(8192, 65536);
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString("{\"sessionId\":\"0123456789abcdef\"}")).IsOk());
        Base::TextBuffer out(arena, 262144);
        Json::JsonWriter writer(out);
        StubGuard guard(stateDir);
        Tools::ToolContext ctx{arena, Base::TextView::FromCString("test"), System::MonotonicMs() + 5000, &guard};
        Base::Status status = spec->handler(ctx, doc.Root(), writer);
        CHECK_INT(static_cast<int64_t>(Base::StatusCode::NOT_FOUND), static_cast<int64_t>(status.code));
    }

    rmdir(stateDir);
}
