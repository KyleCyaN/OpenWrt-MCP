// 工具 wake_on_lan 单元测试。
// SPDX-License-Identifier: GPL-3.0-only
#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/WakeTarget.h"
#include "Policy/ToolGuard.h"
#include "Support/TestFramework.h"
#include "Tools/Tool.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace Tools::WakeOnLan {
using WakeSender = bool (*)(void* context, const char* interfaceName, const unsigned char* packet, size_t length);
Base::Status SendWake(
    ToolContext& context,
    const Json::JsonValue& arguments,
    const char* interfaceDirectory,
    WakeSender sender,
    void* senderContext,
    Json::JsonWriter& result);
}

namespace {

const size_t TEST_OUTPUT_BYTES = 262144;

class FakeGuard final : public Policy::ToolGuard {
public:
    FakeGuard()
        : grants{}
    {
    }

    const Policy::ToolGrants& Grants() const override
    {
        return grants;
    }

    const char* StateDirectory() const override
    {
        return "/tmp";
    }

    void RecordDetail(const char* toolName, Base::TextView clientName, Base::TextView detail) override
    {
        (void)toolName;
        (void)clientName;
        (void)detail;
    }

private:
    Policy::ToolGrants grants;
};

struct FakeSenderState {
    int callCount;
    size_t lastLength;
    unsigned char lastPacket[Platform::WAKE_PACKET_BYTES];
    char lastInterface[32];
};

bool FakeWakeSender(void* context, const char* interfaceName, const unsigned char* packet, size_t length)
{
    FakeSenderState* state = static_cast<FakeSenderState*>(context);
    state->callCount += 1;
    state->lastLength = length;
    if (length == Platform::WAKE_PACKET_BYTES) {
        memcpy(state->lastPacket, packet, length);
    }
    snprintf(state->lastInterface, sizeof(state->lastInterface), "%s", interfaceName);
    return true;
}

const Tools::ToolSpec* FindWakeOnLanSpec()
{
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        if (Base::TextView::FromCString(Tools::TOOL_CATALOG[index]->name)
                .Equals(Base::TextView::FromCString("wake_on_lan"))) {
            return Tools::TOOL_CATALOG[index];
        }
    }
    return nullptr;
}

}

TEST_CASE(WakeOnLanSpecAndSchemaAreValid)
{
    const Tools::ToolSpec* spec = FindWakeOnLanSpec();
    CHECK(spec != nullptr);
    if (spec == nullptr) {
        return;
    }
    CHECK(spec->risk == Tools::RiskLevel::RECOVERABLE);

    Json::JsonDocument schemaDoc;
    CHECK(schemaDoc.Parse(Base::TextView::FromCString(spec->inputSchema)).IsOk());
    CHECK(schemaDoc.Root().Type() == Json::JsonType::OBJECT);
}

TEST_CASE(WakeOnLanRejectsUnknownAndInvalidArguments)
{
    const Tools::ToolSpec* spec = FindWakeOnLanSpec();
    CHECK(spec != nullptr);
    if (spec == nullptr) {
        return;
    }

    FakeGuard guard;
    Base::Arena arena(65536, 1048576);
    Tools::ToolContext context{arena, Base::TextView::FromCString("test"), 0, &guard};

    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString("{\"x\":1}")).IsOk());
        Base::TextBuffer output(arena, TEST_OUTPUT_BYTES);
        Json::JsonWriter writer(output);
        const Base::Status status = spec->handler(context, doc.Root(), writer);
        CHECK(status.code == Base::StatusCode::INVALID_ARGUMENT);
    }
    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString("{}")).IsOk());
        Base::TextBuffer output(arena, TEST_OUTPUT_BYTES);
        Json::JsonWriter writer(output);
        const Base::Status status = spec->handler(context, doc.Root(), writer);
        CHECK(status.code == Base::StatusCode::INVALID_ARGUMENT);
    }
    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString("{\"mac\":\"02:11:22:33:44:55\",\"host\":\"nas\"}")).IsOk());
        Base::TextBuffer output(arena, TEST_OUTPUT_BYTES);
        Json::JsonWriter writer(output);
        const Base::Status status = spec->handler(context, doc.Root(), writer);
        CHECK(status.code == Base::StatusCode::INVALID_ARGUMENT);
    }
    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString("{\"mac\":\"ff:ff:ff:ff:ff:ff\"}")).IsOk());
        Base::TextBuffer output(arena, TEST_OUTPUT_BYTES);
        Json::JsonWriter writer(output);
        const Base::Status status = spec->handler(context, doc.Root(), writer);
        CHECK(status.code == Base::StatusCode::INVALID_ARGUMENT);
    }
}

TEST_CASE(WakeOnLanRequiresGuardAndValidInterface)
{
    char tempDirTemplate[] = "/tmp/openwrt-mcp-wol-XXXXXX";
    char* tempDir = mkdtemp(tempDirTemplate);
    CHECK(tempDir != nullptr);
    if (tempDir == nullptr) {
        return;
    }

    char ifacePath[512];
    const int written = snprintf(ifacePath, sizeof(ifacePath), "%s/br-lan", tempDir);
    CHECK(written > 0 && static_cast<size_t>(written) < sizeof(ifacePath));
    CHECK(mkdir(ifacePath, 0755) == 0);

    Base::Arena arena(65536, 1048576);
    FakeSenderState senderState = {};

    {
        Tools::ToolContext noGuardContext{arena, Base::TextView::FromCString("test"), 0, nullptr};
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString("{\"mac\":\"02:11:22:33:44:55\"}")).IsOk());
        Base::TextBuffer output(arena, TEST_OUTPUT_BYTES);
        Json::JsonWriter writer(output);
        const Base::Status status = Tools::WakeOnLan::SendWake(
            noGuardContext, doc.Root(), tempDir, FakeWakeSender, &senderState, writer);
        CHECK(status.code == Base::StatusCode::PERMISSION_DENIED);
        CHECK_INT(0, senderState.callCount);
    }

    {
        FakeGuard guard;
        Tools::ToolContext guardContext{arena, Base::TextView::FromCString("test"), 0, &guard};
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString("{\"mac\":\"02:11:22:33:44:55\",\"interface\":\"eth99\"}")).IsOk());
        Base::TextBuffer output(arena, TEST_OUTPUT_BYTES);
        Json::JsonWriter writer(output);
        const Base::Status status = Tools::WakeOnLan::SendWake(
            guardContext, doc.Root(), tempDir, FakeWakeSender, &senderState, writer);
        CHECK(status.code == Base::StatusCode::INVALID_ARGUMENT);
        CHECK_INT(0, senderState.callCount);
    }

    {
        FakeGuard guard;
        Tools::ToolContext guardContext{arena, Base::TextView::FromCString("test"), 0, &guard};
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString("{\"mac\":\"02:11:22:33:44:55\"}")).IsOk());
        Base::TextBuffer output(arena, TEST_OUTPUT_BYTES);
        Json::JsonWriter writer(output);
        const Base::Status status = Tools::WakeOnLan::SendWake(
            guardContext, doc.Root(), tempDir, FakeWakeSender, &senderState, writer);
        CHECK(status.IsOk());
        CHECK(writer.Finish().IsOk());
        CHECK_INT(1, senderState.callCount);
        CHECK_UINT(Platform::WAKE_PACKET_BYTES, senderState.lastLength);
        CHECK_TEXT("br-lan", senderState.lastInterface);

        Json::JsonDocument resultDoc;
        CHECK(resultDoc.Parse(output.View()).IsOk());
        Json::JsonValue packetsSent;
        CHECK(resultDoc.Root().FindMember("packetsSent", packetsSent));
        int64_t count = 0;
        CHECK(packetsSent.GetInt64(count));
        CHECK_INT(3, count);
        Json::JsonValue notice;
        CHECK(resultDoc.Root().FindMember("notice", notice));
    }

    rmdir(ifacePath);
    rmdir(tempDir);
}
