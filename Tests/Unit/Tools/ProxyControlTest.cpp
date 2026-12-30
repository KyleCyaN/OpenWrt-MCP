// proxy_control 工具的单元测试：预览、确认码、切换顺序、失败恢复、off、未安装与未选节点拒绝、审计校验。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/ProxyAdapter.h"
#include "Platform/UciRollback.h"
#include "Platform/UciStore.h"
#include "Policy/ToolGuard.h"
#include "System/Clock.h"
#include "Tools/Tool.h"

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace Tools::ProxyControl {
using WriteSwitch = Base::Status (*)(void* context, const Platform::UciEdit& edit);
struct ControlEnvironment {
    const Platform::UciDirectories* directories;
    const char* stateDirectory;
    const char* snapshotRoot;
    const char* scriptDirectory;
    Platform::UbusCall ubusCall;
    void* ubusContext;
    WriteSwitch writeSwitch;
    void* writeContext;
    bool (*isRunning)(void* context, const Platform::ProxyPlugin& plugin);
    void* runningContext;
    bool (*isInstalled)(void* context, const Platform::ProxyPlugin& plugin);
    void* installedContext;
    int64_t waitMs;
};
extern const ToolSpec SPEC;
Base::Status SwitchProxy(ToolContext& context, const Json::JsonValue& arguments, const ControlEnvironment& environment, Json::JsonWriter& result);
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
const size_t CHUNK_BYTES = 4096;
const size_t MAX_BYTES = 1048576;
const size_t OUTPUT_LIMIT = 262144;
// 放宽时限：磁盘停顿约 30 秒时，建快照的 fsync 会用掉原来的时限
const int64_t TEST_TIMEOUT_MS = 120000;

TextView View(const char* text)
{
    return TextView::FromCString(text);
}

bool WriteTextFile(const char* path, const char* content, mode_t mode)
{
    FILE* file = fopen(path, "wb");
    if (file == nullptr) {
        return false;
    }
    const size_t length = strlen(content);
    const size_t written = fwrite(content, 1, length, file);
    fclose(file);
    if (written != length) {
        return false;
    }
    return chmod(path, mode) == 0;
}

bool ReadTextFile(const char* path, char* buffer, size_t bufferSize)
{
    FILE* file = fopen(path, "rb");
    if (file == nullptr) {
        buffer[0] = '\0';
        return false;
    }
    const size_t readBytes = fread(buffer, 1, bufferSize - 1, file);
    fclose(file);
    buffer[readBytes] = '\0';
    return true;
}

void RemoveDirectoryTree(const char* path)
{
    DIR* directory = opendir(path);
    if (directory == nullptr) {
        unlink(path);
        return;
    }
    struct dirent* entry = nullptr;
    while ((entry = readdir(directory)) != nullptr) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        char childPath[512];
        const int written = snprintf(childPath, sizeof(childPath), "%s/%s", path, entry->d_name);
        if (written > 0 && static_cast<size_t>(written) < sizeof(childPath)) {
            struct stat info = {};
            if (lstat(childPath, &info) == 0 && S_ISDIR(info.st_mode)) {
                RemoveDirectoryTree(childPath);
            } else {
                unlink(childPath);
            }
        }
    }
    closedir(directory);
    rmdir(path);
}

class FakeGuard : public Policy::ToolGuard {
public:
    explicit FakeGuard(const char* stateDir, TextBuffer& audit)
        : stateDirectory(stateDir), auditBuffer(audit)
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

    void RecordDetail(const char*, TextView, TextView detail) override
    {
        (void)auditBuffer.Append(detail);
        (void)auditBuffer.Append(View("\n"));
    }

private:
    Policy::ToolGrants grants;
    const char* stateDirectory;
    TextBuffer& auditBuffer;
};

struct FakeProxyState {
    char configDir[512];
    char actionLogPath[512];
    bool installedPasswall;
    bool installedOpenclash;
    bool installedSsr;
    bool failOpenclashStart;
    bool alwaysRunningPasswall;
    int failWriteOnCall;
    int writeCallCount;
};

bool FakeIsInstalled(void* context, const Platform::ProxyPlugin& plugin)
{
    const FakeProxyState* state = static_cast<const FakeProxyState*>(context);
    if (strcmp(plugin.pluginId, "passwall") == 0) {
        return state->installedPasswall;
    }
    if (strcmp(plugin.pluginId, "openclash") == 0) {
        return state->installedOpenclash;
    }
    if (strcmp(plugin.pluginId, "ssr-plus") == 0) {
        return state->installedSsr;
    }
    return false;
}

bool FakeIsRunning(void* context, const Platform::ProxyPlugin& plugin)
{
    const FakeProxyState* state = static_cast<const FakeProxyState*>(context);
    if (state->alwaysRunningPasswall && strcmp(plugin.pluginId, "passwall") == 0) {
        return true;
    }
    if (state->failOpenclashStart && strcmp(plugin.pluginId, "openclash") == 0) {
        return false;
    }
    char logContent[4096];
    if (!ReadTextFile(state->actionLogPath, logContent, sizeof(logContent))) {
        return false;
    }
    const char* service = plugin.serviceName;
    const size_t serviceLen = strlen(service);
    bool running = false;
    const char* cursor = logContent;
    while (*cursor != '\0') {
        const char* lineEnd = strchr(cursor, '\n');
        const size_t lineLen = lineEnd != nullptr ? static_cast<size_t>(lineEnd - cursor) : strlen(cursor);
        if (lineLen > serviceLen + 1 && strncmp(cursor, service, serviceLen) == 0 && cursor[serviceLen] == ' ') {
            const char* action = cursor + serviceLen + 1;
            const size_t actionLen = lineLen - (serviceLen + 1);
            if (actionLen == 4 && strncmp(action, "stop", 4) == 0) {
                running = false;
            } else if ((actionLen == 5 && strncmp(action, "start", 5) == 0) ||
                       (actionLen == 7 && strncmp(action, "restart", 7) == 0)) {
                running = true;
            }
        }
        if (lineEnd == nullptr) {
            break;
        }
        cursor = lineEnd + 1;
    }
    return running;
}

Status FakeWriteSwitch(void* context, const Platform::UciEdit& edit)
{
    FakeProxyState* state = static_cast<FakeProxyState*>(context);
    ++state->writeCallCount;
    if (state->failWriteOnCall > 0 && state->writeCallCount == state->failWriteOnCall) {
        return Status::Fail(StatusCode::INTERNAL, "simulated write failure");
    }
    if (edit.config.Equals(View("passwall")) && edit.optionCount > 0 && edit.options[0].valueCount > 0) {
        char path[512];
        const int written = snprintf(path, sizeof(path), "%s/passwall", state->configDir);
        if (written <= 0 || static_cast<size_t>(written) >= sizeof(path)) {
            return Status::Fail(StatusCode::INTERNAL, "path too long");
        }
        const char* val = edit.options[0].values[0].Equals(View("1")) ? "1" : "0";
        char content[256];
        (void)snprintf(content, sizeof(content),
                       "config global 'global'\n    option enabled '%s'\n    option tcp_node 'node1'\n", val);
        return WriteTextFile(path, content, 0600) ? Status::Ok() : Status::Fail(StatusCode::INTERNAL, "write failed");
    }
    if (edit.config.Equals(View("openclash")) && edit.optionCount > 0 && edit.options[0].valueCount > 0) {
        char path[512];
        const int written = snprintf(path, sizeof(path), "%s/openclash", state->configDir);
        if (written <= 0 || static_cast<size_t>(written) >= sizeof(path)) {
            return Status::Fail(StatusCode::INTERNAL, "path too long");
        }
        const char* val = edit.options[0].values[0].Equals(View("1")) ? "1" : "0";
        char content[256];
        (void)snprintf(content, sizeof(content),
                       "config openclash 'config'\n    option enable '%s'\n    option en_mode 'fake-ip'\n", val);
        return WriteTextFile(path, content, 0600) ? Status::Ok() : Status::Fail(StatusCode::INTERNAL, "write failed");
    }
    return Status::Ok();
}

bool SetupTempEnv(char* rootDir, char* configDir, char* pendingDir, char* stateDir, char* snapshotDir, char* scriptDir, FakeProxyState& state)
{
    if (snprintf(configDir, 512, "%s/config", rootDir) <= 0 ||
        snprintf(pendingDir, 512, "%s/pending", rootDir) <= 0 ||
        snprintf(stateDir, 512, "%s/state", rootDir) <= 0 ||
        snprintf(snapshotDir, 512, "%s/snapshots", rootDir) <= 0 ||
        snprintf(scriptDir, 512, "%s/init.d", rootDir) <= 0) {
        return false;
    }
    if (mkdir(configDir, 0700) != 0 || mkdir(pendingDir, 0700) != 0 ||
        mkdir(stateDir, 0700) != 0 || mkdir(snapshotDir, 0700) != 0 ||
        mkdir(scriptDir, 0700) != 0) {
        return false;
    }
    if (snprintf(state.configDir, sizeof(state.configDir), "%s", configDir) <= 0 ||
        snprintf(state.actionLogPath, sizeof(state.actionLogPath), "%s/actions.log", rootDir) <= 0) {
        return false;
    }

    char passwallScript[512];
    char openclashScript[512];
    if (snprintf(passwallScript, sizeof(passwallScript), "%s/passwall", scriptDir) <= 0 ||
        snprintf(openclashScript, sizeof(openclashScript), "%s/openclash", scriptDir) <= 0) {
        return false;
    }
    char scriptBody[1024];
    (void)snprintf(scriptBody, sizeof(scriptBody), "#!/bin/sh\necho \"passwall $1\" >> \"%s\"\n", state.actionLogPath);
    if (!WriteTextFile(passwallScript, scriptBody, 0755)) {
        return false;
    }
    (void)snprintf(scriptBody, sizeof(scriptBody), "#!/bin/sh\necho \"openclash $1\" >> \"%s\"\n", state.actionLogPath);
    if (!WriteTextFile(openclashScript, scriptBody, 0755)) {
        return false;
    }

    return WriteTextFile(state.actionLogPath, "passwall start\n", 0600);
}
}

TEST_CASE(ProxyControlCatalogSchemaAndGuard)
{
    const ToolSpec* found = nullptr;
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        if (strcmp(Tools::TOOL_CATALOG[index]->name, "proxy_control") == 0) {
            found = Tools::TOOL_CATALOG[index];
            break;
        }
    }
    CHECK(found != nullptr);
    if (found == nullptr) {
        return;
    }
    CHECK(found->risk == RiskLevel::DANGEROUS);

    JsonDocument schemaDoc;
    CHECK(schemaDoc.Parse(View(found->inputSchema)).IsOk());
    CHECK(schemaDoc.Root().Type() == Json::JsonType::OBJECT);

    Arena arena(CHUNK_BYTES, MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argDoc;
    CHECK(argDoc.Parse(View("{\"target\":\"passwall\"}")).IsOk());
    ToolContext noGuardContext = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, nullptr};
    JsonWriter writer(output);
    const Status status = found->handler(noGuardContext, argDoc.Root(), writer);
    CHECK(status.code == StatusCode::PERMISSION_DENIED);

    JsonDocument badArgDoc;
    CHECK(badArgDoc.Parse(View("{\"x\":1}")).IsOk());
    TextBuffer output2(arena, OUTPUT_LIMIT);
    JsonWriter writer2(output2);
    CHECK(found->handler(noGuardContext, badArgDoc.Root(), writer2).code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(ProxyControlSwitchAndRestore)
{
    char tempTemplate[] = "/tmp/openwrt-mcp-XXXXXX";
    char* rootDir = mkdtemp(tempTemplate);
    CHECK(rootDir != nullptr);
    if (rootDir == nullptr) {
        return;
    }

    char configDir[512];
    char pendingDir[512];
    char stateDir[512];
    char snapshotDir[512];
    char scriptDir[512];
    FakeProxyState state = {};
    state.installedPasswall = true;
    state.installedOpenclash = true;
    state.installedSsr = true;
    CHECK(SetupTempEnv(rootDir, configDir, pendingDir, stateDir, snapshotDir, scriptDir, state));

    char passwallCfg[512];
    char openclashCfg[512];
    char ssrCfg[512];
    CHECK(snprintf(passwallCfg, sizeof(passwallCfg), "%s/passwall", configDir) > 0);
    CHECK(snprintf(openclashCfg, sizeof(openclashCfg), "%s/openclash", configDir) > 0);
    CHECK(snprintf(ssrCfg, sizeof(ssrCfg), "%s/shadowsocksr", configDir) > 0);
    CHECK(WriteTextFile(passwallCfg, "config global 'global'\n    option enabled '1'\n    option tcp_node 'node1'\n", 0600));
    CHECK(WriteTextFile(openclashCfg, "config openclash 'config'\n    option enable '0'\n    option en_mode 'fake-ip'\n", 0600));
    CHECK(WriteTextFile(ssrCfg, "config global 'global'\n    option global_server 'nil'\n", 0600));

    const Platform::UciDirectories uciDirs = {configDir, pendingDir};
    const Tools::ProxyControl::ControlEnvironment env = {
        &uciDirs, stateDir, snapshotDir, scriptDir,
        nullptr, nullptr, FakeWriteSwitch, &state,
        FakeIsRunning, &state, FakeIsInstalled, &state, 200
    };

    Arena arena(CHUNK_BYTES, MAX_BYTES);
    TextBuffer auditBuffer(arena, 4096);
    FakeGuard guard(stateDir, auditBuffer);

    // 1. ssr-plus 没有服务器时拒绝
    {
        TextBuffer out(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        CHECK(argDoc.Parse(View("{\"target\":\"ssr-plus\"}")).IsOk());
        ToolContext ctx = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
        JsonWriter writer(out);
        CHECK(Tools::ProxyControl::SwitchProxy(ctx, argDoc.Root(), env, writer).code == StatusCode::UNAVAILABLE);
    }

    // 2. 未安装插件返回 NOT_FOUND
    {
        TextBuffer out(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        CHECK(argDoc.Parse(View("{\"target\":\"passwall2\"}")).IsOk());
        ToolContext ctx = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
        JsonWriter writer(out);
        CHECK(Tools::ProxyControl::SwitchProxy(ctx, argDoc.Root(), env, writer).code == StatusCode::NOT_FOUND);
    }

    // 3. 第一次调用只返回预览，没有任何改动
    char confirmCode[32] = {};
    {
        TextBuffer out(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        CHECK(argDoc.Parse(View("{\"target\":\"openclash\"}")).IsOk());
        ToolContext ctx = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
        JsonWriter writer(out);
        CHECK(Tools::ProxyControl::SwitchProxy(ctx, argDoc.Root(), env, writer).IsOk());
        CHECK(writer.Finish().IsOk());

        JsonDocument doc;
        CHECK(doc.Parse(out.View()).IsOk());
        JsonValue appliedVal;
        CHECK(doc.Root().FindMember("applied", appliedVal));
        bool applied = true;
        CHECK(appliedVal.GetBool(applied));
        CHECK(!applied);

        JsonValue codeVal;
        CHECK(doc.Root().FindMember("confirmCode", codeVal));
        TextView codeView = View("");
        CHECK(codeVal.GetText(codeView));
        CHECK(codeView.length > 0 && codeView.length < sizeof(confirmCode));
        memcpy(confirmCode, codeView.data, codeView.length);
        confirmCode[codeView.length] = '\0';
        CHECK_INT(0, state.writeCallCount);
    }

    // 4. 确认切换：先停 passwall 再启 openclash
    {
        char argJson[128];
        CHECK(snprintf(argJson, sizeof(argJson), "{\"target\":\"openclash\",\"confirm_code\":\"%s\"}", confirmCode) > 0);
        TextBuffer out(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        CHECK(argDoc.Parse(View(argJson)).IsOk());
        ToolContext ctx = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
        JsonWriter writer(out);
        CHECK(Tools::ProxyControl::SwitchProxy(ctx, argDoc.Root(), env, writer).IsOk());
        CHECK(writer.Finish().IsOk());

        JsonDocument doc;
        CHECK(doc.Parse(out.View()).IsOk());
        JsonValue outcomeVal;
        CHECK(doc.Root().FindMember("outcome", outcomeVal));
        TextView outcomeView = View("");
        CHECK(outcomeVal.GetText(outcomeView));
        CHECK(outcomeView.Equals(View("completed")));
        if (!outcomeView.Equals(View("completed"))) {
            printf("切换没有完成，返回内容：%.*s\n", static_cast<int>(out.View().length), out.View().data);
        }

        // 7. 动作记录文件里 "passwall stop" 在 "openclash restart" 之前
        char logContent[4096];
        CHECK(ReadTextFile(state.actionLogPath, logContent, sizeof(logContent)));
        size_t stopPos = 0;
        size_t restartPos = 0;
        CHECK(View(logContent).Find(View("passwall stop"), stopPos));
        CHECK(View(logContent).Find(View("openclash restart"), restartPos));
        CHECK(stopPos < restartPos);

        // 同一个确认码第二次无效
        TextBuffer out2(arena, OUTPUT_LIMIT);
        JsonDocument argDoc2;
        char argJson2[128];
        CHECK(snprintf(argJson2, sizeof(argJson2), "{\"target\":\"passwall\",\"confirm_code\":\"%s\"}", confirmCode) > 0);
        CHECK(argDoc2.Parse(View(argJson2)).IsOk());
        JsonWriter writer2(out2);
        CHECK(!Tools::ProxyControl::SwitchProxy(ctx, argDoc2.Root(), env, writer2).IsOk());
    }

    // 验证审计内容不包含节点编号
    size_t nodePos = 0;
    CHECK(!auditBuffer.View().Find(View("node1"), nodePos));

    // 5. 目标启动失败时恢复 passwall
    state.failOpenclashStart = false;
    {
        // 先恢复初始状态：passwall 运行，openclash 停止
        CHECK(WriteTextFile(state.actionLogPath, "passwall start\n", 0600));
        CHECK(WriteTextFile(passwallCfg, "config global 'global'\n    option enabled '1'\n    option tcp_node 'node1'\n", 0600));
        CHECK(WriteTextFile(openclashCfg, "config openclash 'config'\n    option enable '0'\n    option en_mode 'fake-ip'\n", 0600));

        TextBuffer previewOut(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        CHECK(argDoc.Parse(View("{\"target\":\"openclash\"}")).IsOk());
        ToolContext ctx = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
        JsonWriter previewWriter(previewOut);
        CHECK(Tools::ProxyControl::SwitchProxy(ctx, argDoc.Root(), env, previewWriter).IsOk());
        CHECK(previewWriter.Finish().IsOk());

        JsonDocument previewDoc;
        CHECK(previewDoc.Parse(previewOut.View()).IsOk());
        JsonValue codeVal;
        CHECK(previewDoc.Root().FindMember("confirmCode", codeVal));
        TextView codeView = View("");
        CHECK(codeVal.GetText(codeView));
        memcpy(confirmCode, codeView.data, codeView.length);
        confirmCode[codeView.length] = '\0';

        state.failOpenclashStart = true;
        char argJson[128];
        CHECK(snprintf(argJson, sizeof(argJson), "{\"target\":\"openclash\",\"confirm_code\":\"%s\"}", confirmCode) > 0);
        TextBuffer out(arena, OUTPUT_LIMIT);
        JsonDocument confirmDoc;
        CHECK(confirmDoc.Parse(View(argJson)).IsOk());
        JsonWriter writer(out);
        CHECK(Tools::ProxyControl::SwitchProxy(ctx, confirmDoc.Root(), env, writer).IsOk());
        CHECK(writer.Finish().IsOk());

        JsonDocument doc;
        CHECK(doc.Parse(out.View()).IsOk());
        JsonValue outcomeVal;
        CHECK(doc.Root().FindMember("outcome", outcomeVal));
        TextView outcomeView = View("");
        CHECK(outcomeVal.GetText(outcomeView));
        CHECK(outcomeView.Equals(View("restored")));

        const Platform::ProxyPlugin* passwallPlugin = Platform::FindProxyPlugin(View("passwall"));
        CHECK(passwallPlugin != nullptr);
        if (passwallPlugin != nullptr) {
            CHECK(FakeIsRunning(&state, *passwallPlugin));
        }
    }

    RemoveDirectoryTree(rootDir);
}

TEST_CASE(ProxyControlExtraCases)
{
    char tempTemplate[] = "/tmp/openwrt-mcp-XXXXXX";
    char* rootDir = mkdtemp(tempTemplate);
    CHECK(rootDir != nullptr);
    if (rootDir == nullptr) {
        return;
    }

    char configDir[512];
    char pendingDir[512];
    char stateDir[512];
    char snapshotDir[512];
    char scriptDir[512];
    FakeProxyState state = {};
    state.installedPasswall = true;
    state.installedOpenclash = true;
    CHECK(SetupTempEnv(rootDir, configDir, pendingDir, stateDir, snapshotDir, scriptDir, state));

    char passwallCfg[512];
    char openclashCfg[512];
    CHECK(snprintf(passwallCfg, sizeof(passwallCfg), "%s/passwall", configDir) > 0);
    CHECK(snprintf(openclashCfg, sizeof(openclashCfg), "%s/openclash", configDir) > 0);
    CHECK(WriteTextFile(passwallCfg, "config global 'global'\n    option enabled '1'\n    option tcp_node 'node1'\n", 0600));
    CHECK(WriteTextFile(openclashCfg, "config openclash 'config'\n    option enable '0'\n    option en_mode 'fake-ip'\n", 0600));

    const Platform::UciDirectories uciDirs = {configDir, pendingDir};
    const Tools::ProxyControl::ControlEnvironment env = {
        &uciDirs, stateDir, snapshotDir, scriptDir,
        nullptr, nullptr, FakeWriteSwitch, &state,
        FakeIsRunning, &state, FakeIsInstalled, &state, 200
    };

    Arena arena(CHUNK_BYTES, MAX_BYTES);
    TextBuffer auditBuffer(arena, 4096);
    FakeGuard guard(stateDir, auditBuffer);

    // 13. uci-pending 过期时允许预览，未过期时拒绝
    char uciPendingPath[512];
    CHECK(snprintf(uciPendingPath, sizeof(uciPendingPath), "%s/uci-pending", stateDir) > 0);
    CHECK(WriteTextFile(uciPendingPath, "{\"expiresAtMs\":1}", 0600));
    {
        TextBuffer out(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        CHECK(argDoc.Parse(View("{\"target\":\"openclash\"}")).IsOk());
        ToolContext ctx = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
        JsonWriter writer(out);
        CHECK(Tools::ProxyControl::SwitchProxy(ctx, argDoc.Root(), env, writer).IsOk());
    }
    {
        char freshPending[128];
        CHECK(snprintf(freshPending, sizeof(freshPending), "{\"expiresAtMs\":%lld}", static_cast<long long>(MonotonicMs() + 60000)) > 0);
        CHECK(WriteTextFile(uciPendingPath, freshPending, 0600));
        TextBuffer out(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        CHECK(argDoc.Parse(View("{\"target\":\"openclash\"}")).IsOk());
        ToolContext ctx = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
        JsonWriter writer(out);
        CHECK(Tools::ProxyControl::SwitchProxy(ctx, argDoc.Root(), env, writer).code == StatusCode::UNAVAILABLE);
    }
    unlink(uciPendingPath);

    // 12. pending 目录里有非空 passwall 文件时返回 UNAVAILABLE，没有写入
    char pendingPasswall[512];
    CHECK(snprintf(pendingPasswall, sizeof(pendingPasswall), "%s/passwall", pendingDir) > 0);
    CHECK(WriteTextFile(pendingPasswall, "passwall.global.enabled='0'\n", 0600));
    state.writeCallCount = 0;
    {
        TextBuffer out(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        CHECK(argDoc.Parse(View("{\"target\":\"openclash\"}")).IsOk());
        ToolContext ctx = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
        JsonWriter writer(out);
        CHECK(Tools::ProxyControl::SwitchProxy(ctx, argDoc.Root(), env, writer).code == StatusCode::UNAVAILABLE);
        CHECK_INT(0, state.writeCallCount);
    }
    unlink(pendingPasswall);

    // 10. 预览之后改掉 openclash 的开关再确认：旧确认码无效，没有写入
    {
        TextBuffer previewOut(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        CHECK(argDoc.Parse(View("{\"target\":\"openclash\"}")).IsOk());
        ToolContext ctx = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
        JsonWriter previewWriter(previewOut);
        CHECK(Tools::ProxyControl::SwitchProxy(ctx, argDoc.Root(), env, previewWriter).IsOk());
        CHECK(previewWriter.Finish().IsOk());

        JsonDocument previewDoc;
        CHECK(previewDoc.Parse(previewOut.View()).IsOk());
        JsonValue codeVal;
        CHECK(previewDoc.Root().FindMember("confirmCode", codeVal));
        TextView codeView = View("");
        CHECK(codeVal.GetText(codeView));
        char code[32] = {};
        memcpy(code, codeView.data, codeView.length);
        code[codeView.length] = '\0';

        CHECK(WriteTextFile(openclashCfg, "config openclash 'config'\n    option enable '1'\n    option en_mode 'fake-ip'\n", 0600));

        char argJson[128];
        CHECK(snprintf(argJson, sizeof(argJson), "{\"target\":\"openclash\",\"confirm_code\":\"%s\"}", code) > 0);
        TextBuffer out(arena, OUTPUT_LIMIT);
        JsonDocument confirmDoc;
        CHECK(confirmDoc.Parse(View(argJson)).IsOk());
        JsonWriter writer(out);
        CHECK(!Tools::ProxyControl::SwitchProxy(ctx, confirmDoc.Root(), env, writer).IsOk());
        CHECK_INT(0, state.writeCallCount);

        CHECK(WriteTextFile(openclashCfg, "config openclash 'config'\n    option enable '0'\n    option en_mode 'fake-ip'\n", 0600));
    }

    // 8. writeSwitch 第二次调用失败：outcome 为 "restored"，reason 为 "could not write the configuration"
    {
        TextBuffer previewOut(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        CHECK(argDoc.Parse(View("{\"target\":\"openclash\"}")).IsOk());
        ToolContext ctx = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
        JsonWriter previewWriter(previewOut);
        CHECK(Tools::ProxyControl::SwitchProxy(ctx, argDoc.Root(), env, previewWriter).IsOk());
        CHECK(previewWriter.Finish().IsOk());

        JsonDocument previewDoc;
        CHECK(previewDoc.Parse(previewOut.View()).IsOk());
        JsonValue codeVal;
        CHECK(previewDoc.Root().FindMember("confirmCode", codeVal));
        TextView codeView = View("");
        CHECK(codeVal.GetText(codeView));
        char code[32] = {};
        memcpy(code, codeView.data, codeView.length);
        code[codeView.length] = '\0';

        state.writeCallCount = 0;
        state.failWriteOnCall = 2;
        char argJson[128];
        CHECK(snprintf(argJson, sizeof(argJson), "{\"target\":\"openclash\",\"confirm_code\":\"%s\"}", code) > 0);
        TextBuffer out(arena, OUTPUT_LIMIT);
        JsonDocument confirmDoc;
        CHECK(confirmDoc.Parse(View(argJson)).IsOk());
        JsonWriter writer(out);
        CHECK(Tools::ProxyControl::SwitchProxy(ctx, confirmDoc.Root(), env, writer).IsOk());
        CHECK(writer.Finish().IsOk());

        state.failWriteOnCall = 0;

        JsonDocument doc;
        CHECK(doc.Parse(out.View()).IsOk());
        JsonValue outcomeVal;
        JsonValue reasonVal;
        CHECK(doc.Root().FindMember("outcome", outcomeVal));
        CHECK(doc.Root().FindMember("reason", reasonVal));
        TextView outcomeView = View("");
        TextView reasonView = View("");
        CHECK(outcomeVal.GetText(outcomeView));
        CHECK(reasonVal.GetText(reasonView));
        CHECK(outcomeView.Equals(View("restored")));
        CHECK(reasonView.Equals(View("could not write the configuration")));
        const Platform::ProxyPlugin* passwallPlugin = Platform::FindProxyPlugin(View("passwall"));
        CHECK(passwallPlugin != nullptr);
        if (passwallPlugin != nullptr) {
            CHECK(FakeIsRunning(&state, *passwallPlugin));
        }
    }

    // 11. 停止脚本成功但 passwall 仍显示在运行：不能报 completed，reason 为 "could not stop the previous plugin"
    {
        TextBuffer previewOut(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        CHECK(argDoc.Parse(View("{\"target\":\"openclash\"}")).IsOk());
        ToolContext ctx = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
        JsonWriter previewWriter(previewOut);
        CHECK(Tools::ProxyControl::SwitchProxy(ctx, argDoc.Root(), env, previewWriter).IsOk());
        CHECK(previewWriter.Finish().IsOk());

        JsonDocument previewDoc;
        CHECK(previewDoc.Parse(previewOut.View()).IsOk());
        JsonValue codeVal;
        CHECK(previewDoc.Root().FindMember("confirmCode", codeVal));
        TextView codeView = View("");
        CHECK(codeVal.GetText(codeView));
        char code[32] = {};
        memcpy(code, codeView.data, codeView.length);
        code[codeView.length] = '\0';

        state.alwaysRunningPasswall = true;
        char argJson[128];
        CHECK(snprintf(argJson, sizeof(argJson), "{\"target\":\"openclash\",\"confirm_code\":\"%s\"}", code) > 0);
        TextBuffer out(arena, OUTPUT_LIMIT);
        JsonDocument confirmDoc;
        CHECK(confirmDoc.Parse(View(argJson)).IsOk());
        JsonWriter writer(out);
        CHECK(Tools::ProxyControl::SwitchProxy(ctx, confirmDoc.Root(), env, writer).IsOk());
        CHECK(writer.Finish().IsOk());
        state.alwaysRunningPasswall = false;

        JsonDocument doc;
        CHECK(doc.Parse(out.View()).IsOk());
        JsonValue outcomeVal;
        JsonValue reasonVal;
        CHECK(doc.Root().FindMember("outcome", outcomeVal));
        CHECK(doc.Root().FindMember("reason", reasonVal));
        TextView outcomeView = View("");
        TextView reasonView = View("");
        CHECK(outcomeVal.GetText(outcomeView));
        CHECK(reasonVal.GetText(reasonView));
        CHECK(!outcomeView.Equals(View("completed")));
        CHECK(reasonView.Equals(View("could not stop the previous plugin")));
    }

    // 9. target "off"：两个插件都在运行时全部停止，outcome 为 "completed"
    {
        CHECK(WriteTextFile(state.actionLogPath, "passwall start\nopenclash start\n", 0600));
        CHECK(WriteTextFile(passwallCfg, "config global 'global'\n    option enabled '1'\n    option tcp_node 'node1'\n", 0600));
        CHECK(WriteTextFile(openclashCfg, "config openclash 'config'\n    option enable '1'\n    option en_mode 'fake-ip'\n", 0600));

        TextBuffer previewOut(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        CHECK(argDoc.Parse(View("{\"target\":\"off\"}")).IsOk());
        ToolContext ctx = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, &guard};
        JsonWriter previewWriter(previewOut);
        CHECK(Tools::ProxyControl::SwitchProxy(ctx, argDoc.Root(), env, previewWriter).IsOk());
        CHECK(previewWriter.Finish().IsOk());

        JsonDocument previewDoc;
        CHECK(previewDoc.Parse(previewOut.View()).IsOk());
        JsonValue codeVal;
        CHECK(previewDoc.Root().FindMember("confirmCode", codeVal));
        TextView codeView = View("");
        CHECK(codeVal.GetText(codeView));
        char code[32] = {};
        memcpy(code, codeView.data, codeView.length);
        code[codeView.length] = '\0';

        char argJson[128];
        CHECK(snprintf(argJson, sizeof(argJson), "{\"target\":\"off\",\"confirm_code\":\"%s\"}", code) > 0);
        TextBuffer out(arena, OUTPUT_LIMIT);
        JsonDocument confirmDoc;
        CHECK(confirmDoc.Parse(View(argJson)).IsOk());
        JsonWriter writer(out);
        CHECK(Tools::ProxyControl::SwitchProxy(ctx, confirmDoc.Root(), env, writer).IsOk());
        CHECK(writer.Finish().IsOk());

        JsonDocument doc;
        CHECK(doc.Parse(out.View()).IsOk());
        JsonValue outcomeVal;
        CHECK(doc.Root().FindMember("outcome", outcomeVal));
        TextView outcomeView = View("");
        CHECK(outcomeVal.GetText(outcomeView));
        CHECK(outcomeView.Equals(View("completed")));
        if (!outcomeView.Equals(View("completed"))) {
            printf("切换没有完成，返回内容：%.*s\n", static_cast<int>(out.View().length), out.View().data);
        }
    }

    RemoveDirectoryTree(rootDir);
}
