// system_reboot 工具的单元测试。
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
#include "System/StateFile.h"
#include "Tools/Tool.h"

#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace Tools::SystemReboot {
using RebootFunction = bool (*)(void* context);
extern const Tools::ToolSpec SPEC;
Base::Status ScheduleReboot(Tools::ToolContext& context, const Json::JsonValue& arguments, RebootFunction reboot, void* rebootContext, Json::JsonWriter& result);
}

using Base::Arena;
using Base::Status;
using Base::StatusCode;
using Base::TextBuffer;
using Base::TextView;
using Json::JsonDocument;
using Json::JsonValue;
using Json::JsonWriter;
using System::MonotonicMs;
using Tools::RiskLevel;
using Tools::ToolContext;
using Tools::ToolSpec;

namespace {

const size_t DEFAULT_CHUNK_BYTES = 1024;
const size_t DEFAULT_MAX_BYTES = 1048576;
const size_t OUTPUT_LIMIT = 262144;
const int64_t TEST_TIMEOUT_MS = 10000;

class FakeGuard final : public Policy::ToolGuard {
public:
    explicit FakeGuard(const char* stateDir)
    {
        stateDirectory = stateDir;
        grants = {nullptr, nullptr, nullptr, nullptr, nullptr};
    }

    const Policy::ToolGrants& Grants() const override
    {
        return grants;
    }

    const char* StateDirectory() const override
    {
        return stateDirectory;
    }

    void RecordDetail(const char* /*toolName*/, TextView /*clientName*/, TextView /*detail*/) override
    {
    }

private:
    const char* stateDirectory;
    Policy::ToolGrants grants;
};

TextView View(const char* text)
{
    return TextView::FromCString(text);
}

const ToolSpec* FindSpecByName(const char* name)
{
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        if (strcmp(Tools::TOOL_CATALOG[index]->name, name) == 0) {
            return Tools::TOOL_CATALOG[index];
        }
    }
    return nullptr;
}

bool FakeRebootCreateMarker(void* context)
{
    const char* markerPath = static_cast<const char*>(context);
    const int fd = open(markerPath, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        return false;
    }
    close(fd);
    return true;
}

void RemoveDirectoryRecursive(const char* path)
{
    DIR* dirHandle = opendir(path);
    if (dirHandle != nullptr) {
        while (true) {
            struct dirent* entry = readdir(dirHandle);
            if (entry == nullptr) {
                break;
            }
            if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
                continue;
            }
            char child[PATH_MAX];
            const int written = snprintf(child, sizeof(child), "%s/%s", path, entry->d_name);
            if (written > 0 && static_cast<size_t>(written) < sizeof(child)) {
                struct stat childStat;
                if (lstat(child, &childStat) == 0 && S_ISDIR(childStat.st_mode)) {
                    RemoveDirectoryRecursive(child);
                } else {
                    (void)unlink(child);
                }
            }
        }
        closedir(dirHandle);
    }
    (void)rmdir(path);
}

} // namespace

TEST_CASE(SystemRebootCatalogAndValidation)
{
    const ToolSpec* spec = FindSpecByName("system_reboot");
    CHECK(spec != nullptr);
    if (spec == nullptr) {
        return;
    }
    CHECK(spec->risk == RiskLevel::DANGEROUS);

    JsonDocument schemaDoc;
    CHECK(schemaDoc.Parse(View(spec->inputSchema)).IsOk());
    CHECK(schemaDoc.Root().Type() == Json::JsonType::OBJECT);

    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument unknownDoc;
    CHECK(unknownDoc.Parse(View("{\"x\":1}")).IsOk());
    ToolContext noGuardContext = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, nullptr};
    JsonWriter writer(output);
    CHECK(Tools::SystemReboot::ScheduleReboot(noGuardContext, unknownDoc.Root(), FakeRebootCreateMarker, nullptr, writer).code == StatusCode::INVALID_ARGUMENT);

    JsonDocument badDelayDoc;
    CHECK(badDelayDoc.Parse(View("{\"delaySeconds\":4}")).IsOk());
    TextBuffer output2(arena, OUTPUT_LIMIT);
    JsonWriter writer2(output2);
    CHECK(Tools::SystemReboot::ScheduleReboot(noGuardContext, badDelayDoc.Root(), FakeRebootCreateMarker, nullptr, writer2).code == StatusCode::INVALID_ARGUMENT);

    JsonDocument validDoc;
    CHECK(validDoc.Parse(View("{}")).IsOk());
    TextBuffer output3(arena, OUTPUT_LIMIT);
    JsonWriter writer3(output3);
    CHECK(Tools::SystemReboot::ScheduleReboot(noGuardContext, validDoc.Root(), FakeRebootCreateMarker, nullptr, writer3).code == StatusCode::PERMISSION_DENIED);
}

TEST_CASE(SystemRebootPreviewConfirmAndMarker)
{
    char tempDir[] = "/tmp/openwrt-mcp-reboot-test-XXXXXX";
    CHECK(mkdtemp(tempDir) != nullptr);

    char markerPath[PATH_MAX];
    const int markerWritten = snprintf(markerPath, sizeof(markerPath), "%s/rebooted.marker", tempDir);
    CHECK(markerWritten > 0 && static_cast<size_t>(markerWritten) < sizeof(markerPath));

    FakeGuard guard(tempDir);
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer previewOutput(arena, OUTPUT_LIMIT);
    JsonDocument previewArgDoc;
    CHECK(previewArgDoc.Parse(View("{\"delaySeconds\":5}")).IsOk());
    ToolContext context = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
    JsonWriter previewWriter(previewOutput);

    const Status previewStatus = Tools::SystemReboot::ScheduleReboot(context, previewArgDoc.Root(), FakeRebootCreateMarker, markerPath, previewWriter);
    CHECK(previewStatus.IsOk());
    CHECK(previewWriter.Finish().IsOk());

    struct stat fileStat;
    CHECK(lstat(markerPath, &fileStat) != 0);
    TextBuffer pendingCheck(arena, 64);
    CHECK(System::ReadStateFile(tempDir, "reboot-pending", pendingCheck).code == StatusCode::NOT_FOUND);

    JsonDocument previewDoc;
    CHECK(previewDoc.Parse(previewOutput.View()).IsOk());
    JsonValue codeVal;
    CHECK(previewDoc.Root().FindMember("confirmCode", codeVal));
    TextView codeView = View("");
    CHECK(codeVal.GetText(codeView));

    // 修改参数后旧确认码无效
    char changedJson[128];
    const int changedWritten = snprintf(changedJson, sizeof(changedJson), "{\"delaySeconds\":6,\"confirm_code\":\"%.*s\"}", static_cast<int>(codeView.length), codeView.data);
    CHECK(changedWritten > 0 && static_cast<size_t>(changedWritten) < sizeof(changedJson));
    JsonDocument changedDoc;
    CHECK(changedDoc.Parse(View(changedJson)).IsOk());
    TextBuffer changedOutput(arena, OUTPUT_LIMIT);
    JsonWriter changedWriter(changedOutput);
    CHECK(!Tools::SystemReboot::ScheduleReboot(context, changedDoc.Root(), FakeRebootCreateMarker, markerPath, changedWriter).IsOk());

    // 重新获取确认码并使用原参数确认
    TextBuffer previewOutput2(arena, OUTPUT_LIMIT);
    JsonWriter previewWriter2(previewOutput2);
    CHECK(Tools::SystemReboot::ScheduleReboot(context, previewArgDoc.Root(), FakeRebootCreateMarker, markerPath, previewWriter2).IsOk());
    CHECK(previewWriter2.Finish().IsOk());
    JsonDocument previewDoc2;
    CHECK(previewDoc2.Parse(previewOutput2.View()).IsOk());
    JsonValue codeVal2;
    CHECK(previewDoc2.Root().FindMember("confirmCode", codeVal2));
    TextView codeView2 = View("");
    CHECK(codeVal2.GetText(codeView2));

    char confirmJson[128];
    const int confirmWritten = snprintf(confirmJson, sizeof(confirmJson), "{\"delaySeconds\":5,\"confirm_code\":\"%.*s\"}", static_cast<int>(codeView2.length), codeView2.data);
    CHECK(confirmWritten > 0 && static_cast<size_t>(confirmWritten) < sizeof(confirmJson));
    JsonDocument confirmDoc;
    CHECK(confirmDoc.Parse(View(confirmJson)).IsOk());
    TextBuffer confirmOutput(arena, OUTPUT_LIMIT);
    JsonWriter confirmWriter(confirmOutput);
    const Status confirmStatus = Tools::SystemReboot::ScheduleReboot(context, confirmDoc.Root(), FakeRebootCreateMarker, markerPath, confirmWriter);
    CHECK(confirmStatus.IsOk());
    CHECK(confirmWriter.Finish().IsOk());

    // 等待最多 8 秒出现标记文件
    bool markerFound = false;
    const int64_t waitEndMs = MonotonicMs() + 8000;
    while (MonotonicMs() < waitEndMs) {
        if (lstat(markerPath, &fileStat) == 0) {
            markerFound = true;
            break;
        }
        usleep(100000);
    }
    CHECK(markerFound);

    RemoveDirectoryRecursive(tempDir);
}

TEST_CASE(SystemRebootRejectsPendingStates)
{
    char tempDir[] = "/tmp/openwrt-mcp-reboot-state-XXXXXX";
    CHECK(mkdtemp(tempDir) != nullptr);

    FakeGuard guard(tempDir);
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    JsonDocument argDoc;
    CHECK(argDoc.Parse(View("{}")).IsOk());
    ToolContext context = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};

    char uciJson[128];
    const int uciWritten = snprintf(uciJson, sizeof(uciJson), "{\"expiresAtMs\":%lld}", static_cast<long long>(MonotonicMs() + 60000));
    CHECK(uciWritten > 0 && static_cast<size_t>(uciWritten) < sizeof(uciJson));
    CHECK(System::CreateStateFile(tempDir, "uci-pending", View(uciJson)).IsOk());
    TextBuffer out1(arena, OUTPUT_LIMIT);
    JsonWriter w1(out1);
    CHECK(Tools::SystemReboot::ScheduleReboot(context, argDoc.Root(), FakeRebootCreateMarker, nullptr, w1).code == StatusCode::UNAVAILABLE);
    CHECK(System::RemoveStateFile(tempDir, "uci-pending"));

    // 已过期的 uci-pending 允许预览成功
    CHECK(System::CreateStateFile(tempDir, "uci-pending", View("{\"expiresAtMs\":1}")).IsOk());
    TextBuffer outExpired(arena, OUTPUT_LIMIT);
    JsonWriter wExpired(outExpired);
    CHECK(Tools::SystemReboot::ScheduleReboot(context, argDoc.Root(), FakeRebootCreateMarker, nullptr, wExpired).IsOk());
    CHECK(wExpired.Finish().IsOk());
    CHECK(System::RemoveStateFile(tempDir, "uci-pending"));

    CHECK(System::CreateStateFile(tempDir, "reboot-pending", View("1")).IsOk());
    TextBuffer out2(arena, OUTPUT_LIMIT);
    JsonWriter w2(out2);
    CHECK(Tools::SystemReboot::ScheduleReboot(context, argDoc.Root(), FakeRebootCreateMarker, nullptr, w2).code == StatusCode::UNAVAILABLE);

    RemoveDirectoryRecursive(tempDir);
}

TEST_CASE(SystemRebootCancelledWhenConfigChangeWaiting)
{
    char tempDir[] = "/tmp/openwrt-mcp-reboot-cancel-XXXXXX";
    CHECK(mkdtemp(tempDir) != nullptr);

    char markerPath[PATH_MAX];
    const int markerWritten = snprintf(markerPath, sizeof(markerPath), "%s/rebooted.marker", tempDir);
    CHECK(markerWritten > 0 && static_cast<size_t>(markerWritten) < sizeof(markerPath));

    FakeGuard guard(tempDir);
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer previewOutput(arena, OUTPUT_LIMIT);
    JsonDocument previewArgDoc;
    CHECK(previewArgDoc.Parse(View("{\"delaySeconds\":5}")).IsOk());
    ToolContext context = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
    JsonWriter previewWriter(previewOutput);
    CHECK(Tools::SystemReboot::ScheduleReboot(context, previewArgDoc.Root(), FakeRebootCreateMarker, markerPath, previewWriter).IsOk());
    CHECK(previewWriter.Finish().IsOk());

    JsonDocument previewDoc;
    CHECK(previewDoc.Parse(previewOutput.View()).IsOk());
    JsonValue codeVal;
    CHECK(previewDoc.Root().FindMember("confirmCode", codeVal));
    TextView codeView = View("");
    CHECK(codeVal.GetText(codeView));

    char confirmJson[128];
    const int confirmWritten = snprintf(confirmJson, sizeof(confirmJson), "{\"delaySeconds\":5,\"confirm_code\":\"%.*s\"}", static_cast<int>(codeView.length), codeView.data);
    CHECK(confirmWritten > 0 && static_cast<size_t>(confirmWritten) < sizeof(confirmJson));
    JsonDocument confirmDoc;
    CHECK(confirmDoc.Parse(View(confirmJson)).IsOk());
    TextBuffer confirmOutput(arena, OUTPUT_LIMIT);
    JsonWriter confirmWriter(confirmOutput);
    CHECK(Tools::SystemReboot::ScheduleReboot(context, confirmDoc.Root(), FakeRebootCreateMarker, markerPath, confirmWriter).IsOk());
    CHECK(confirmWriter.Finish().IsOk());

    // 确认后立即写入未过期的 uci-pending
    char uciJson[128];
    const int uciWritten = snprintf(uciJson, sizeof(uciJson), "{\"expiresAtMs\":%lld}", static_cast<long long>(MonotonicMs() + 60000));
    CHECK(uciWritten > 0 && static_cast<size_t>(uciWritten) < sizeof(uciJson));
    CHECK(System::CreateStateFile(tempDir, "uci-pending", View(uciJson)).IsOk());

    sleep(7);

    struct stat fileStat;
    CHECK(lstat(markerPath, &fileStat) != 0);
    TextBuffer pendingCheck(arena, 64);
    CHECK(System::ReadStateFile(tempDir, "reboot-pending", pendingCheck).code == StatusCode::NOT_FOUND);

    RemoveDirectoryRecursive(tempDir);
}
