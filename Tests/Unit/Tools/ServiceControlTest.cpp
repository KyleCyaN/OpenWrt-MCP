// service_control 工具的单元测试：目录登记、参数校验、权限控制、执行与输出脱敏。
// SPDX-License-Identifier: GPL-3.0-only
#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/ServiceManager.h"
#include "Policy/ToolGuard.h"
#include "System/Clock.h"
#include "Tools/Tool.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace Tools::ServiceControl {
extern const Tools::ToolSpec SPEC;
Base::Status ControlService(Tools::ToolContext& context, const Json::JsonValue& arguments, const Platform::ServiceDirectories& directories, Json::JsonWriter& result);
}

using Base::Arena;
using Base::Array;
using Base::Status;
using Base::StatusCode;
using Base::TextBuffer;
using Base::TextView;
using Json::JsonDocument;
using Json::JsonValue;
using Json::JsonWriter;
using Platform::ServiceDirectories;
using Policy::ToolGrants;
using Policy::ToolGuard;
using System::MonotonicMs;
using Tools::RiskLevel;
using Tools::ToolContext;
using Tools::ToolSpec;

namespace {

const size_t TEST_ARENA_CHUNK = 4096;
const size_t TEST_ARENA_MAX = 1048576;
const size_t OUTPUT_LIMIT = 262144;
const int64_t TEST_TIMEOUT_MS = 10000;

TextView View(const char* text)
{
    return TextView::FromCString(text);
}

class FakeServiceGuard final : public ToolGuard {
public:
    explicit FakeServiceGuard(Arena& arena) : allowedServices(arena), lastDetail(arena, 512)
    {
        grants = {};
        grants.services = &allowedServices;
    }

    const ToolGrants& Grants() const override
    {
        return grants;
    }

    const char* StateDirectory() const override
    {
        return "/tmp";
    }

    void RecordDetail(const char*, TextView, TextView detail) override
    {
        (void)lastDetail.Append(detail);
    }

    Array<TextView> allowedServices;
    ToolGrants grants;
    TextBuffer lastDetail;
};

bool WriteScript(const char* directory, const char* name, const char* content)
{
    char path[512];
    const int written = snprintf(path, sizeof(path), "%s/%s", directory, name);
    if (written < 0 || static_cast<size_t>(written) >= sizeof(path)) {
        return false;
    }
    const int descriptor = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0755);
    if (descriptor < 0) {
        return false;
    }
    const size_t length = strlen(content);
    const ssize_t bytesWritten = write(descriptor, content, length);
    close(descriptor);
    return bytesWritten >= 0 && static_cast<size_t>(bytesWritten) == length && chmod(path, 0755) == 0;
}

void RemoveFile(const char* directory, const char* name)
{
    char path[512];
    const int written = snprintf(path, sizeof(path), "%s/%s", directory, name);
    if (written >= 0 && static_cast<size_t>(written) < sizeof(path)) {
        unlink(path);
    }
}

Status CallControl(Arena& arena, ToolGuard* guard, const ServiceDirectories& directories, const char* argsJson, TextBuffer& output)
{
    JsonDocument doc;
    CHECK(doc.Parse(View(argsJson)).IsOk());
    ToolContext context = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, guard};
    JsonWriter writer(output);
    const Status status = Tools::ServiceControl::ControlService(context, doc.Root(), directories, writer);
    if (status.IsOk()) {
        CHECK(writer.Finish().IsOk());
    }
    return status;
}

} // namespace

TEST_CASE(ServiceControlListedInCatalog)
{
    bool found = false;
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        const ToolSpec* tool = Tools::TOOL_CATALOG[index];
        if (tool != nullptr && tool->name != nullptr && strcmp(tool->name, "service_control") == 0) {
            found = true;
            CHECK(tool->risk == RiskLevel::RECOVERABLE);
            CHECK(tool->isAvailable == nullptr);
            CHECK(tool->handler != nullptr);
            JsonDocument schemaDoc;
            CHECK(schemaDoc.Parse(View(tool->inputSchema)).IsOk());
        }
    }
    CHECK(found);
}

TEST_CASE(ServiceControlRejectsBadArgsAndMissingGuard)
{
    Arena arena(TEST_ARENA_CHUNK, TEST_ARENA_MAX);
    TextBuffer output(arena, OUTPUT_LIMIT);
    ServiceDirectories dirs = {"/tmp", "/tmp"};

    CHECK(CallControl(arena, nullptr, dirs, "{\"x\":1}", output).code == StatusCode::INVALID_ARGUMENT);
    CHECK(CallControl(arena, nullptr, dirs, "{\"service\":\"dnsmasq\"}", output).code == StatusCode::INVALID_ARGUMENT);
    CHECK(CallControl(arena, nullptr, dirs, "{\"service\":\"dnsmasq\",\"action\":\"bad\"}", output).code == StatusCode::INVALID_ARGUMENT);
    CHECK(CallControl(arena, nullptr, dirs, "{\"service\":\"dnsmasq\",\"action\":\"restart\"}", output).code == StatusCode::PERMISSION_DENIED);
}

TEST_CASE(ServiceControlExecutesAndEnforcesGrants)
{
    char scriptsTemplate[] = "/tmp/openwrt-mcp-sc-scripts-XXXXXX";
    char linksTemplate[] = "/tmp/openwrt-mcp-sc-links-XXXXXX";
    char* scriptsDir = mkdtemp(scriptsTemplate);
    char* linksDir = mkdtemp(linksTemplate);
    CHECK(scriptsDir != nullptr && linksDir != nullptr);
    if (scriptsDir == nullptr || linksDir == nullptr) {
        return;
    }

    char markerPath[512];
    const int markerWritten = snprintf(markerPath, sizeof(markerPath), "%s/ran.marker", linksDir);
    CHECK(markerWritten > 0 && static_cast<size_t>(markerWritten) < sizeof(markerPath));

    char networkScript[1024];
    const int netWritten = snprintf(networkScript, sizeof(networkScript), "#!/bin/sh\necho \"ok\"\ntouch \"%s\"\n", markerPath);
    CHECK(netWritten > 0 && static_cast<size_t>(netWritten) < sizeof(networkScript));

    CHECK(WriteScript(scriptsDir, "demo", "#!/bin/sh\necho \"password=FakeSecretValue123\"\n"));
    CHECK(WriteScript(scriptsDir, "network", networkScript));
    CHECK(WriteScript(scriptsDir, "openwrt-mcp", "#!/bin/sh\necho \"nope\"\n"));

    ServiceDirectories dirs = {scriptsDir, linksDir};

    {
        Arena arena(TEST_ARENA_CHUNK, TEST_ARENA_MAX);
        FakeServiceGuard guard(arena);
        TextBuffer output(arena, OUTPUT_LIMIT);
        const Status status = CallControl(arena, &guard, dirs, "{\"service\":\"demo\",\"action\":\"restart\"}", output);
        CHECK(status.IsOk());
        size_t pos = 0;
        CHECK(!output.View().Find(View("FakeSecretValue123"), pos));
        JsonDocument replyDoc;
        CHECK(replyDoc.Parse(output.View()).IsOk());
        JsonValue notice;
        CHECK(replyDoc.Root().FindMember("notice", notice));
    }

    {
        Arena arena(TEST_ARENA_CHUNK, TEST_ARENA_MAX);
        FakeServiceGuard guard(arena);
        TextBuffer output(arena, OUTPUT_LIMIT);
        CHECK(CallControl(arena, &guard, dirs, "{\"service\":\"network\",\"action\":\"restart\"}", output).code == StatusCode::PERMISSION_DENIED);
        struct stat markerStat = {};
        CHECK(stat(markerPath, &markerStat) != 0);

        CHECK(guard.allowedServices.Push(View("network")).IsOk());
        CHECK(CallControl(arena, &guard, dirs, "{\"service\":\"network\",\"action\":\"restart\"}", output).IsOk());
        CHECK(stat(markerPath, &markerStat) == 0);
    }

    {
        Arena arena(TEST_ARENA_CHUNK, TEST_ARENA_MAX);
        FakeServiceGuard guard(arena);
        CHECK(guard.allowedServices.Push(View("openwrt-mcp")).IsOk());
        TextBuffer output(arena, OUTPUT_LIMIT);
        CHECK(CallControl(arena, &guard, dirs, "{\"service\":\"openwrt-mcp\",\"action\":\"stop\"}", output).code == StatusCode::PERMISSION_DENIED);
    }

    unlink(markerPath);
    RemoveFile(scriptsDir, "demo");
    RemoveFile(scriptsDir, "network");
    RemoveFile(scriptsDir, "openwrt-mcp");
    rmdir(scriptsDir);
    rmdir(linksDir);
}
