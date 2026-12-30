// ProcessTrace 单元测试。
// SPDX-License-Identifier: GPL-3.0-only
#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Policy/ToolGuard.h"
#include "System/Clock.h"
#include "Tools/Tool.h"

#include <string.h>

namespace Tools::ProcessTrace {
extern const ToolSpec SPEC;
}

namespace {

class StubGuard : public Policy::ToolGuard {
public:
    StubGuard() : grants{} {}
    const Policy::ToolGrants& Grants() const override { return grants; }
    const char* StateDirectory() const override { return "/tmp"; }
    void RecordDetail(const char*, Base::TextView, Base::TextView) override {}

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

TEST_CASE(ProcessTrace_SpecAndValidation)
{
    const Tools::ToolSpec* spec = FindCatalogSpec("process_trace");
    CHECK(spec != nullptr);
    if (spec == nullptr) {
        return;
    }
    CHECK_INT(static_cast<int64_t>(Tools::RiskLevel::NEEDS_GRANT), static_cast<int64_t>(spec->risk));

    Json::JsonDocument schemaDoc;
    CHECK(schemaDoc.Parse(Base::TextView::FromCString(spec->inputSchema)).IsOk());

    // 未知参数 / filter 不在名单 / seconds 31 -> INVALID_ARGUMENT
    const char* invalidCases[] = {
        "{\"x\":1}",
        "{\"processId\":100,\"filter\":\"invalid\"}",
        "{\"processId\":100,\"seconds\":31}",
    };
    for (size_t index = 0; index < sizeof(invalidCases) / sizeof(invalidCases[0]); ++index) {
        Base::Arena arena(8192, 65536);
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString(invalidCases[index])).IsOk());
        Base::TextBuffer out(arena, 262144);
        Json::JsonWriter writer(out);
        StubGuard guard;
        Tools::ToolContext ctx{arena, Base::TextView::FromCString("test"), System::MonotonicMs() + 5000, &guard};
        Base::Status status = spec->handler(ctx, doc.Root(), writer);
        CHECK_INT(static_cast<int64_t>(Base::StatusCode::INVALID_ARGUMENT), static_cast<int64_t>(status.code));
    }

    // PID 1 被拒绝
    {
        Base::Arena arena(8192, 65536);
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString("{\"processId\":1}")).IsOk());
        Base::TextBuffer out(arena, 262144);
        Json::JsonWriter writer(out);
        StubGuard guard;
        Tools::ToolContext ctx{arena, Base::TextView::FromCString("test"), System::MonotonicMs() + 5000, &guard};
        Base::Status status = spec->handler(ctx, doc.Root(), writer);
        CHECK_INT(static_cast<int64_t>(Base::StatusCode::PERMISSION_DENIED), static_cast<int64_t>(status.code));
    }

    // 没有 guard 被拒绝
    {
        Base::Arena arena(8192, 65536);
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString("{\"processId\":999999}")).IsOk());
        Base::TextBuffer out(arena, 262144);
        Json::JsonWriter writer(out);
        Tools::ToolContext ctx{arena, Base::TextView::FromCString("test"), System::MonotonicMs() + 5000, nullptr};
        Base::Status status = spec->handler(ctx, doc.Root(), writer);
        CHECK(status.code == Base::StatusCode::PERMISSION_DENIED || status.code == Base::StatusCode::NOT_FOUND);
    }
}
