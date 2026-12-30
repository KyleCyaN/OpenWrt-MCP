// NetworkProbe 工具单元测试：验证参数校验、权限检查、速率限制与目录清理。
// SPDX-License-Identifier: GPL-3.0-only
#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Policy/ToolGuard.h"
#include "Support/TestFramework.h"
#include "System/Clock.h"
#include "System/StateFile.h"
#include "Tools/Tool.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

namespace {

class MockGuard : public Policy::ToolGuard {
public:
    explicit MockGuard(const char* stateDir)
        : stateDirectory(stateDir)
    {
        grants.writePaths = nullptr;
        grants.runPaths = nullptr;
        grants.services = nullptr;
        grants.ubusMethods = nullptr;
        grants.probeTargets = nullptr;
    }

    const Policy::ToolGrants& Grants() const override
    {
        return grants;
    }

    const char* StateDirectory() const override
    {
        return stateDirectory;
    }

    void RecordDetail(const char*, Base::TextView, Base::TextView) override
    {
    }

private:
    Policy::ToolGrants grants;
    const char* stateDirectory;
};

const Tools::ToolSpec* FindToolSpec(const char* name)
{
    Base::TextView target = Base::TextView::FromCString(name);
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        if (Base::TextView::FromCString(Tools::TOOL_CATALOG[index]->name).Equals(target)) {
            return Tools::TOOL_CATALOG[index];
        }
    }
    return nullptr;
}

void CleanupTempDir(const char* dirPath)
{
    char filePath[256];
    int written = snprintf(filePath, sizeof(filePath), "%s/probe-rate", dirPath);
    if (written > 0 && static_cast<size_t>(written) < sizeof(filePath)) {
        (void)unlink(filePath);
    }
    int lockWritten = snprintf(filePath, sizeof(filePath), "%s/probe-rate.lock", dirPath);
    if (lockWritten > 0 && static_cast<size_t>(lockWritten) < sizeof(filePath)) {
        (void)unlink(filePath);
    }
    (void)rmdir(dirPath);
}

Base::Status InvokeNetworkProbe(const char* jsonArgs, Policy::ToolGuard* guard)
{
    const Tools::ToolSpec* spec = FindToolSpec("network_probe");
    if (spec == nullptr) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, "spec not found");
    }

    Base::Arena arena(65536, 1048576);
    Json::JsonDocument doc;
    Base::Status parseStatus = doc.Parse(Base::TextView::FromCString(jsonArgs));
    if (!parseStatus.IsOk()) {
        return parseStatus;
    }

    Base::TextBuffer output(arena, 262144);
    Json::JsonWriter writer(output);
    Tools::ToolContext context{arena, Base::TextView::FromCString("test-client"), System::MonotonicMs() + 10000, guard};
    return spec->handler(context, doc.Root(), writer);
}

}

TEST_CASE(NetworkProbe_SpecAndSchema)
{
    const Tools::ToolSpec* spec = FindToolSpec("network_probe");
    CHECK(spec != nullptr);
    if (spec == nullptr) {
        return;
    }
    CHECK(spec->risk == Tools::RiskLevel::RECOVERABLE);
    CHECK(spec->isAvailable == nullptr);

    Json::JsonDocument schemaDoc;
    Base::Status status = schemaDoc.Parse(Base::TextView::FromCString(spec->inputSchema));
    CHECK(status.IsOk());
    CHECK(schemaDoc.Root().Type() == Json::JsonType::OBJECT);
}

TEST_CASE(NetworkProbe_ArgumentValidation)
{
    char dirTemplate[] = "/tmp/openwrt-mcp-XXXXXX";
    char* tempDir = mkdtemp(dirTemplate);
    CHECK(tempDir != nullptr);
    if (tempDir == nullptr) {
        return;
    }
    MockGuard guard(tempDir);

    CHECK(InvokeNetworkProbe("{\"x\":1}", &guard).code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK(InvokeNetworkProbe("{\"target\":123,\"type\":\"ping\"}", &guard).code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK(InvokeNetworkProbe("{\"target\":\"192.168.1.1\",\"type\":\"http\"}", &guard).code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK(InvokeNetworkProbe("{\"target\":\"192.168.1.1\",\"type\":\"ping\",\"count\":0}", &guard).code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK(InvokeNetworkProbe("{\"target\":\"192.168.1.1\",\"type\":\"ping\",\"timeoutMs\":50}", &guard).code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK(InvokeNetworkProbe("{\"target\":\"192.168.1.1\",\"type\":\"tcp\",\"port\":0}", &guard).code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK(InvokeNetworkProbe("{\"target\":\"192.168.1.1\",\"type\":\"ping\",\"port\":80}", &guard).code == Base::StatusCode::INVALID_ARGUMENT);
    CHECK(InvokeNetworkProbe("{\"target\":\"192.168.1.1\",\"type\":\"dns\"}", &guard).code == Base::StatusCode::INVALID_ARGUMENT);

    CleanupTempDir(tempDir);
}

TEST_CASE(NetworkProbe_RequiresGuardAndRejectsLoopbackAndUngrantedPublic)
{
    CHECK(InvokeNetworkProbe("{\"target\":\"192.168.1.1\",\"type\":\"ping\"}", nullptr).code == Base::StatusCode::PERMISSION_DENIED);

    char dirTemplate[] = "/tmp/openwrt-mcp-XXXXXX";
    char* tempDir = mkdtemp(dirTemplate);
    CHECK(tempDir != nullptr);
    if (tempDir == nullptr) {
        return;
    }
    MockGuard guard(tempDir);

    CHECK(InvokeNetworkProbe("{\"target\":\"127.0.0.1\",\"type\":\"ping\"}", &guard).code == Base::StatusCode::PERMISSION_DENIED);
    CHECK(InvokeNetworkProbe("{\"target\":\"::ffff:127.0.0.1\",\"type\":\"ping\"}", &guard).code == Base::StatusCode::PERMISSION_DENIED);
    CHECK(InvokeNetworkProbe("{\"target\":\"8.8.8.8\",\"type\":\"ping\"}", &guard).code == Base::StatusCode::PERMISSION_DENIED);

    Base::Arena arena(4096, 65536);
    Base::TextBuffer rateContent(arena, 4096);
    Base::Status readStatus = System::ReadStateFile(tempDir, "probe-rate", rateContent);
    CHECK(readStatus.code == Base::StatusCode::NOT_FOUND);

    CleanupTempDir(tempDir);
}

TEST_CASE(NetworkProbe_RateLimitBlocksTwentyFirstCall)
{
    char dirTemplate[] = "/tmp/openwrt-mcp-XXXXXX";
    char* tempDir = mkdtemp(dirTemplate);
    CHECK(tempDir != nullptr);
    if (tempDir == nullptr) {
        return;
    }
    MockGuard guard(tempDir);

    Base::Arena arena(4096, 65536);
    Base::TextBuffer rateContent(arena, 4096);
    int64_t nowMs = System::MonotonicMs();
    for (int index = 0; index < 20; ++index) {
        CHECK(rateContent.AppendInt64(nowMs).IsOk());
        CHECK(rateContent.Append(Base::TextView::FromCString("\n")).IsOk());
    }
    CHECK(System::WriteStateFile(tempDir, "probe-rate", rateContent.View()).IsOk());

    Base::Status status = InvokeNetworkProbe("{\"target\":\"192.168.1.1\",\"type\":\"tcp\",\"port\":80}", &guard);
    CHECK(status.code == Base::StatusCode::UNAVAILABLE);

    Base::Status domainStatus = InvokeNetworkProbe("{\"target\":\"nas.example.invalid\",\"type\":\"ping\"}", &guard);
    CHECK(domainStatus.code == Base::StatusCode::UNAVAILABLE);
    CHECK_TEXT("too many probes; try again later", domainStatus.message);

    CleanupTempDir(tempDir);
}
