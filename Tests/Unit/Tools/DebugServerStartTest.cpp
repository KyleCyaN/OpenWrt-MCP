// DebugServerStart 单元测试。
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

#include <string.h>

namespace Tools::DebugServerStart {
extern const ToolSpec SPEC;
Base::Status BuildDebugArguments(Base::Arena& arena, const char* gdbServer, int processId, Base::TextView program, const Base::Array<Base::TextView>& programArguments, const char* const*& arguments);
}

namespace {

class StubGuard : public Policy::ToolGuard {
public:
    StubGuard(Base::Arena& arena) : runPaths(arena), grants{}
    {
        grants.runPaths = &runPaths;
    }
    const Policy::ToolGrants& Grants() const override { return grants; }
    const char* StateDirectory() const override { return "/tmp"; }
    void RecordDetail(const char*, Base::TextView, Base::TextView) override {}

    Base::Array<Base::TextView> runPaths;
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

TEST_CASE(DebugServerStart_SpecAndSchemaValid)
{
    const Tools::ToolSpec* spec = FindCatalogSpec("debug_server_start");
    CHECK(spec != nullptr);
    if (spec == nullptr) {
        return;
    }
    CHECK_INT(static_cast<int64_t>(Tools::RiskLevel::NEEDS_GRANT), static_cast<int64_t>(spec->risk));

    Json::JsonDocument schemaDoc;
    Base::Status status = schemaDoc.Parse(Base::TextView::FromCString(spec->inputSchema));
    CHECK(status.IsOk());
}

TEST_CASE(DebugServerStart_BuildDebugArgumentsUsesStandardStreams)
{
    Base::Arena arena(4096, 65536);
    Base::Array<Base::TextView> emptyArgs(arena);
    const char* const* argv = nullptr;

    Base::Status status = Tools::DebugServerStart::BuildDebugArguments(
        arena, "/usr/bin/gdbserver", 1234, {nullptr, 0}, emptyArgs, argv);
    CHECK(status.IsOk());
    CHECK(argv != nullptr);
    if (argv == nullptr) {
        return;
    }
    CHECK_TEXT("/usr/bin/gdbserver", argv[0]);
    CHECK_TEXT("--once", argv[1]);
    CHECK_TEXT("--attach", argv[2]);
    CHECK_TEXT("-", argv[3]);
    CHECK_TEXT("1234", argv[4]);
    CHECK(argv[5] == nullptr);

    Base::Array<Base::TextView> programArgs(arena);
    CHECK(programArgs.Push(Base::TextView::FromCString("x")).IsOk());
    const char* const* programArgv = nullptr;
    status = Tools::DebugServerStart::BuildDebugArguments(
        arena, "/usr/bin/gdbserver", -1, Base::TextView::FromCString("/root/a.out"), programArgs, programArgv);
    CHECK(status.IsOk());
    CHECK(programArgv != nullptr);
    if (programArgv == nullptr) {
        return;
    }
    CHECK_TEXT("/usr/bin/gdbserver", programArgv[0]);
    CHECK_TEXT("--once", programArgv[1]);
    CHECK_TEXT("-", programArgv[2]);
    CHECK_TEXT("/root/a.out", programArgv[3]);
    CHECK_TEXT("x", programArgv[4]);
    CHECK(programArgv[5] == nullptr);
}

TEST_CASE(DebugServerStart_RejectsInvalidArgumentsAndMissingGuard)
{
    const char* cases[] = {
        "{\"x\":1}",
        "{}",
        "{\"processId\":100,\"program\":\"/usr/bin/app\"}",
        "{\"processId\":100,\"arguments\":[\"-v\"]}",
        "{\"processId\":100,\"port\":80}",
    };

    for (size_t index = 0; index < sizeof(cases) / sizeof(cases[0]); ++index) {
        Base::Arena arena(8192, 65536);
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString(cases[index])).IsOk());
        Base::TextBuffer out(arena, 262144);
        Json::JsonWriter writer(out);
        StubGuard guard(arena);
        Tools::ToolContext ctx{arena, Base::TextView::FromCString("test"), System::MonotonicMs() + 5000, &guard};
        Base::Status status = Tools::DebugServerStart::SPEC.handler(ctx, doc.Root(), writer);
        CHECK_INT(static_cast<int64_t>(Base::StatusCode::INVALID_ARGUMENT), static_cast<int64_t>(status.code));
    }

    // 没有 guard 时返回 PERMISSION_DENIED
    {
        Base::Arena arena(8192, 65536);
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString("{\"program\":\"/usr/bin/app\"}")).IsOk());
        Base::TextBuffer out(arena, 262144);
        Json::JsonWriter writer(out);
        Tools::ToolContext ctx{arena, Base::TextView::FromCString("test"), System::MonotonicMs() + 5000, nullptr};
        Base::Status status = Tools::DebugServerStart::SPEC.handler(ctx, doc.Root(), writer);
        CHECK_INT(static_cast<int64_t>(Base::StatusCode::PERMISSION_DENIED), static_cast<int64_t>(status.code));
    }

    // 没有授权的 program 被拒绝
    {
        Base::Arena arena(8192, 65536);
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString("{\"program\":\"/usr/bin/app\"}")).IsOk());
        Base::TextBuffer out(arena, 262144);
        Json::JsonWriter writer(out);
        StubGuard guard(arena);
        Tools::ToolContext ctx{arena, Base::TextView::FromCString("test"), System::MonotonicMs() + 5000, &guard};
        Base::Status status = Tools::DebugServerStart::SPEC.handler(ctx, doc.Root(), writer);
        CHECK(status.code == Base::StatusCode::PERMISSION_DENIED || status.code == Base::StatusCode::UNAVAILABLE);
    }
}
