// proxy_status 工具的单元测试：目录登记、参数校验、多插件运行提示、未运行提示与敏感信息过滤。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/PluginState.h"
#include "Platform/UciStore.h"
#include "System/Clock.h"
#include "Tools/Tool.h"

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace Tools::ProxyStatus {
struct ProxyEnvironment {
    const Platform::UciDirectories* directories;
    const char* stateDirectory;
    const Platform::PluginEnvironment* plugins;
};
extern const ToolSpec SPEC;
Base::Status ReportProxyStatus(ToolContext& context, const ProxyEnvironment& environment, Json::JsonWriter& result);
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
const int64_t TEST_TIMEOUT_MS = 10000;

TextView View(const char* text)
{
    return TextView::FromCString(text);
}

bool WriteTextFile(const char* path, const char* content)
{
    FILE* file = fopen(path, "wb");
    if (file == nullptr) {
        return false;
    }
    const size_t length = strlen(content);
    const size_t written = fwrite(content, 1, length, file);
    fclose(file);
    return written == length;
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

bool ArrayContainsText(const JsonValue& arrayValue, const char* expected)
{
    const TextView expectedView = View(expected);
    for (size_t index = 0; index < arrayValue.ItemCount(); ++index) {
        JsonValue item;
        TextView itemText = View("");
        if (arrayValue.ItemAt(index, item) && item.GetText(itemText) && itemText.Equals(expectedView)) {
            return true;
        }
    }
    return false;
}

bool ContainsSubstring(TextView haystack, const char* needle)
{
    size_t position = 0;
    return haystack.Find(View(needle), position);
}
}

TEST_CASE(ProxyStatusCatalogAndSchema)
{
    const ToolSpec* found = nullptr;
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        if (strcmp(Tools::TOOL_CATALOG[index]->name, "proxy_status") == 0) {
            found = Tools::TOOL_CATALOG[index];
            break;
        }
    }
    CHECK(found != nullptr);
    if (found == nullptr) {
        return;
    }
    CHECK(found->risk == RiskLevel::READ_ONLY);

    JsonDocument schemaDoc;
    CHECK(schemaDoc.Parse(View(found->inputSchema)).IsOk());
    CHECK(schemaDoc.Root().Type() == Json::JsonType::OBJECT);

    Arena arena(CHUNK_BYTES, MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argDoc;
    CHECK(argDoc.Parse(View("{\"x\":1}")).IsOk());
    ToolContext context = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, nullptr};
    JsonWriter writer(output);
    const Status status = found->handler(context, argDoc.Root(), writer);
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(ProxyStatusMultipleRunningAndSwitchedOnNotRunning)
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
    CHECK(snprintf(configDir, sizeof(configDir), "%s/config", rootDir) > 0);
    CHECK(snprintf(pendingDir, sizeof(pendingDir), "%s/pending", rootDir) > 0);
    CHECK(snprintf(stateDir, sizeof(stateDir), "%s/state", rootDir) > 0);
    CHECK(mkdir(configDir, 0700) == 0);
    CHECK(mkdir(pendingDir, 0700) == 0);
    CHECK(mkdir(stateDir, 0700) == 0);

    char passwallPath[512];
    char openclashPath[512];
    char ssrPath[512];
    CHECK(snprintf(passwallPath, sizeof(passwallPath), "%s/passwall", configDir) > 0);
    CHECK(snprintf(openclashPath, sizeof(openclashPath), "%s/openclash", configDir) > 0);
    CHECK(snprintf(ssrPath, sizeof(ssrPath), "%s/shadowsocksr", configDir) > 0);

    CHECK(WriteTextFile(passwallPath,
                        "config global 'global'\n"
                        "    option enabled '1'\n"
                        "    option tcp_proxy_mode 'gfwlist'\n"
                        "    option tcp_node 'node1'\n"
                        "config nodes 'node1'\n"
                        "    option address '203.0.113.5'\n"
                        "    option password 'FakeSecretValue123'\n"));
    CHECK(WriteTextFile(openclashPath,
                        "config openclash 'config'\n"
                        "    option enable '1'\n"
                        "    option en_mode 'fake-ip'\n"));
    CHECK(WriteTextFile(ssrPath,
                        "config global 'global'\n"
                        "    option global_server 'cfg01'\n"));

    Arena arena(CHUNK_BYTES, MAX_BYTES);
    Platform::PluginEnvironment pluginEnv(arena);
    pluginEnv.hasRunState = true;
    CHECK(pluginEnv.services.Push({View("passwall"), true, false, -1, true, true, nullptr, 0}).IsOk());
    CHECK(pluginEnv.services.Push({View("openclash"), true, false, -1, true, true, nullptr, 0}).IsOk());
    CHECK(pluginEnv.services.Push({View("shadowsocksr"), true, false, -1, true, false, nullptr, 0}).IsOk());
    CHECK(pluginEnv.processes.Push({101, 1, View("xray"), 'S', 1, 0, 0, 0, 0}).IsOk());
    CHECK(pluginEnv.commandLines.Push(View("/usr/bin/xray -config /var/etc/passwall/TCP.json")).IsOk());
    CHECK(pluginEnv.processes.Push({202, 1, View("clash"), 'S', 1, 0, 0, 0, 0}).IsOk());
    CHECK(pluginEnv.commandLines.Push(View("/etc/openclash/clash -d /etc/openclash")).IsOk());

    const Platform::UciDirectories uciDirs = {configDir, pendingDir};
    const Tools::ProxyStatus::ProxyEnvironment env = {&uciDirs, stateDir, &pluginEnv};

    TextBuffer output(arena, OUTPUT_LIMIT);
    ToolContext context = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS, nullptr};
    JsonWriter writer(output);
    const Status status = Tools::ProxyStatus::ReportProxyStatus(context, env, writer);
    CHECK(status.IsOk());
    CHECK(writer.Finish().IsOk());

    CHECK(!ContainsSubstring(output.View(), "FakeSecretValue123"));
    CHECK(!ContainsSubstring(output.View(), "203.0.113.5"));

    JsonDocument doc;
    CHECK(doc.Parse(output.View()).IsOk());
    JsonValue root = doc.Root();
    JsonValue runningCount;
    CHECK(root.FindMember("runningCount", runningCount));
    int64_t countVal = 0;
    CHECK(runningCount.GetInt64(countVal));
    CHECK_INT(2, countVal);

    JsonValue notes;
    CHECK(root.FindMember("notes", notes));
    CHECK(ArrayContainsText(notes, "more than one proxy plugin is running"));
    CHECK(ArrayContainsText(notes, "ssr-plus is switched on but not running"));

    JsonValue notice;
    CHECK(root.FindMember("notice", notice));

    RemoveDirectoryTree(rootDir);
}
