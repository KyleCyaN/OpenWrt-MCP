#include "Platform/ProxyAdapter.h"
// SPDX-License-Identifier: GPL-3.0-only

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Support/TestFramework.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {

const size_t TEST_ARENA_CHUNK = 4096;
const size_t TEST_ARENA_MAX = 65536;

// 创建临时测试目录（含 config、pending、state 子目录）
struct TempProxyWorkspace {
    char rootPath[128];
    char configPath[160];
    char pendingPath[160];
    char statePath[160];
    Platform::UciDirectories directories;

    TempProxyWorkspace()
    {
        memset(rootPath, 0, sizeof(rootPath));
        memset(configPath, 0, sizeof(configPath));
        memset(pendingPath, 0, sizeof(pendingPath));
        memset(statePath, 0, sizeof(statePath));
        directories = {nullptr, nullptr};

        snprintf(rootPath, sizeof(rootPath), "/tmp/openwrt-mcp-proxy-XXXXXX");
        char* created = mkdtemp(rootPath);
        CHECK(created != nullptr);
        if (created == nullptr) {
            return;
        }

        const int configWritten = snprintf(configPath, sizeof(configPath), "%s/config", rootPath);
        CHECK(configWritten > 0 && static_cast<size_t>(configWritten) < sizeof(configPath));
        const int pendingWritten = snprintf(pendingPath, sizeof(pendingPath), "%s/pending", rootPath);
        CHECK(pendingWritten > 0 && static_cast<size_t>(pendingWritten) < sizeof(pendingPath));
        const int stateWritten = snprintf(statePath, sizeof(statePath), "%s/state", rootPath);
        CHECK(stateWritten > 0 && static_cast<size_t>(stateWritten) < sizeof(statePath));

        CHECK_INT(0, mkdir(configPath, 0700));
        CHECK_INT(0, mkdir(pendingPath, 0700));
        CHECK_INT(0, mkdir(statePath, 0700));
        directories = {configPath, pendingPath};
    }

    ~TempProxyWorkspace()
    {
        if (rootPath[0] == '\0') {
            return;
        }
        const char* const configFiles[] = {"passwall", "passwall2", "openclash", "shadowsocksr"};
        for (size_t index = 0; index < sizeof(configFiles) / sizeof(configFiles[0]); ++index) {
            char filePath[200];
            const int written = snprintf(filePath, sizeof(filePath), "%s/%s", configPath, configFiles[index]);
            if (written > 0 && static_cast<size_t>(written) < sizeof(filePath)) {
                unlink(filePath);
            }
        }
        char stateFile[200];
        const int stateWritten = snprintf(stateFile, sizeof(stateFile), "%s/proxy-shadowsocksr", statePath);
        if (stateWritten > 0 && static_cast<size_t>(stateWritten) < sizeof(stateFile)) {
            unlink(stateFile);
        }
        rmdir(configPath);
        rmdir(pendingPath);
        rmdir(statePath);
        rmdir(rootPath);
    }

    void WriteConfig(const char* name, const char* content) const
    {
        char filePath[200];
        const int written = snprintf(filePath, sizeof(filePath), "%s/%s", configPath, name);
        CHECK(written > 0 && static_cast<size_t>(written) < sizeof(filePath));
        if (written <= 0 || static_cast<size_t>(written) >= sizeof(filePath)) {
            return;
        }
        const int descriptor = open(filePath, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        CHECK(descriptor >= 0);
        if (descriptor < 0) {
            return;
        }
        const size_t totalBytes = strlen(content);
        size_t offset = 0;
        while (offset < totalBytes) {
            const ssize_t wrote = write(descriptor, content + offset, totalBytes - offset);
            if (wrote < 0 && errno == EINTR) {
                continue;
            }
            CHECK(wrote > 0);
            if (wrote <= 0) {
                break;
            }
            offset += static_cast<size_t>(wrote);
        }
        close(descriptor);
    }

    void RemoveConfig(const char* name) const
    {
        char filePath[200];
        const int written = snprintf(filePath, sizeof(filePath), "%s/%s", configPath, name);
        if (written > 0 && static_cast<size_t>(written) < sizeof(filePath)) {
            unlink(filePath);
        }
    }
};

}

TEST_CASE(ProxyAdapterFindPlugin)
{
    CHECK_UINT(4, Platform::PROXY_PLUGIN_COUNT);
    const Platform::ProxyPlugin* passwall = Platform::FindProxyPlugin(Base::TextView::FromCString("passwall"));
    CHECK(passwall != nullptr);
    if (passwall == nullptr) {
        return;
    }
    CHECK_TEXT("passwall", passwall->configName);
    CHECK(Platform::FindProxyPlugin(Base::TextView::FromCString("passwall2")) != nullptr);
    CHECK(Platform::FindProxyPlugin(Base::TextView::FromCString("openclash")) != nullptr);
    CHECK(Platform::FindProxyPlugin(Base::TextView::FromCString("ssr-plus")) != nullptr);
    CHECK(Platform::FindProxyPlugin(Base::TextView::FromCString("unknown")) == nullptr);
}

TEST_CASE(ProxyAdapterReadAllPluginsOnAndOff)
{
    TempProxyWorkspace workspace;
    workspace.WriteConfig("passwall",
        "config global 'global_cfg'\n"
        "\toption enabled '1'\n"
        "\toption tcp_proxy_mode 'gfwlist'\n");
    workspace.WriteConfig("passwall2",
        "config global\n"
        "\toption enabled '0'\n");
    workspace.WriteConfig("openclash",
        "config openclash 'config'\n"
        "\toption enable '1'\n"
        "\toption en_mode 'fake-ip'\n");
    workspace.WriteConfig("shadowsocksr",
        "config global\n"
        "\toption global_server 'node_a'\n"
        "\toption run_mode 'router'\n"
        "config servers 'node_a'\n"
        "\toption password 'FakeSecretValue123'\n");

    Base::Arena arena(TEST_ARENA_CHUNK, TEST_ARENA_MAX);
    Platform::ProxyConfigState state = {};

    const Platform::ProxyPlugin* passwall = Platform::FindProxyPlugin(Base::TextView::FromCString("passwall"));
    CHECK(passwall != nullptr);
    if (passwall == nullptr) {
        return;
    }
    CHECK(Platform::ReadProxyConfig(arena, workspace.directories, workspace.statePath, *passwall, state).IsOk());
    CHECK(state.hasConfig);
    CHECK(state.isEnabled);
    CHECK(state.canEnable);
    CHECK(state.mode.Equals(Base::TextView::FromCString("gfwlist")));

    const Platform::ProxyPlugin* passwall2 = Platform::FindProxyPlugin(Base::TextView::FromCString("passwall2"));
    CHECK(passwall2 != nullptr);
    if (passwall2 == nullptr) {
        return;
    }
    CHECK(Platform::ReadProxyConfig(arena, workspace.directories, workspace.statePath, *passwall2, state).IsOk());
    CHECK(state.hasConfig);
    CHECK(!state.isEnabled);
    CHECK(state.canEnable);
    CHECK_UINT(0, state.mode.length);

    const Platform::ProxyPlugin* openclash = Platform::FindProxyPlugin(Base::TextView::FromCString("openclash"));
    CHECK(openclash != nullptr);
    if (openclash == nullptr) {
        return;
    }
    CHECK(Platform::ReadProxyConfig(arena, workspace.directories, workspace.statePath, *openclash, state).IsOk());
    CHECK(state.hasConfig);
    CHECK(state.isEnabled);
    CHECK(state.canEnable);
    CHECK(state.mode.Equals(Base::TextView::FromCString("fake-ip")));

    const Platform::ProxyPlugin* ssrPlus = Platform::FindProxyPlugin(Base::TextView::FromCString("ssr-plus"));
    CHECK(ssrPlus != nullptr);
    if (ssrPlus == nullptr) {
        return;
    }
    CHECK(Platform::ReadProxyConfig(arena, workspace.directories, workspace.statePath, *ssrPlus, state).IsOk());
    CHECK(state.hasConfig);
    CHECK(state.isEnabled);
    CHECK(state.canEnable);
    CHECK(state.mode.Equals(Base::TextView::FromCString("router")));
}

TEST_CASE(ProxyAdapterMissingConfigAndMissingSection)
{
    TempProxyWorkspace workspace;
    Base::Arena arena(TEST_ARENA_CHUNK, TEST_ARENA_MAX);
    const Platform::ProxyPlugin* passwall = Platform::FindProxyPlugin(Base::TextView::FromCString("passwall"));
    CHECK(passwall != nullptr);
    if (passwall == nullptr) {
        return;
    }

    Platform::ProxyConfigState state = {};
    CHECK(Platform::ReadProxyConfig(arena, workspace.directories, workspace.statePath, *passwall, state).IsOk());
    CHECK(!state.hasConfig);

    workspace.WriteConfig("passwall",
        "config nodes 'n1'\n"
        "\toption address '127.0.0.1'\n");
    CHECK(Platform::ReadProxyConfig(arena, workspace.directories, workspace.statePath, *passwall, state).IsOk());
    CHECK(state.hasConfig);
    CHECK(!state.isEnabled);
    CHECK(!state.canEnable);
}

TEST_CASE(ProxyAdapterInvalidModeBecomesEmpty)
{
    TempProxyWorkspace workspace;
    workspace.WriteConfig("passwall",
        "config global 'g'\n"
        "\toption enabled '1'\n"
        "\toption tcp_proxy_mode 'Bad Mode'\n");

    Base::Arena arena(TEST_ARENA_CHUNK, TEST_ARENA_MAX);
    const Platform::ProxyPlugin* passwall = Platform::FindProxyPlugin(Base::TextView::FromCString("passwall"));
    CHECK(passwall != nullptr);
    if (passwall == nullptr) {
        return;
    }
    Platform::ProxyConfigState state = {};
    CHECK(Platform::ReadProxyConfig(arena, workspace.directories, workspace.statePath, *passwall, state).IsOk());
    CHECK(state.hasConfig);
    CHECK_UINT(0, state.mode.length);
}

TEST_CASE(ProxyAdapterSwitchSsrPlusRoundTripAndDeletedNode)
{
    TempProxyWorkspace workspace;
    workspace.WriteConfig("shadowsocksr",
        "config global 'global_cfg'\n"
        "\toption global_server 'node_secret'\n"
        "\toption run_mode 'router'\n"
        "config servers 'node_secret'\n"
        "\toption password 'FakeSecretValue123'\n");

    const Platform::ProxyPlugin* ssrPlus = Platform::FindProxyPlugin(Base::TextView::FromCString("ssr-plus"));
    CHECK(ssrPlus != nullptr);
    if (ssrPlus == nullptr) {
        return;
    }

    // 已经打开时再打开不产生改动
    {
        Base::Arena arena(TEST_ARENA_CHUNK, TEST_ARENA_MAX);
        Base::Array<Platform::UciEdit> edits(arena);
        CHECK(Platform::BuildProxySwitch(arena, workspace.directories, workspace.statePath, *ssrPlus, true, edits).IsOk());
        CHECK_UINT(0, edits.Count());
    }

    // 关闭 ssr-plus：保存原节点并设为 nil
    {
        Base::Arena arena(TEST_ARENA_CHUNK, TEST_ARENA_MAX);
        Base::Array<Platform::UciEdit> edits(arena);
        CHECK(Platform::BuildProxySwitch(arena, workspace.directories, workspace.statePath, *ssrPlus, false, edits).IsOk());
        CHECK_UINT(1, edits.Count());
        CHECK(edits.At(0).options[0].values[0].Equals(Base::TextView::FromCString("nil")));
    }

    // 模拟配置已关闭后再打开：恢复原来的节点编号
    workspace.WriteConfig("shadowsocksr",
        "config global 'global_cfg'\n"
        "\toption global_server 'nil'\n"
        "\toption run_mode 'router'\n"
        "config servers 'node_secret'\n"
        "\toption password 'FakeSecretValue123'\n");
    {
        Base::Arena arena(TEST_ARENA_CHUNK, TEST_ARENA_MAX);
        Base::Array<Platform::UciEdit> edits(arena);
        CHECK(Platform::BuildProxySwitch(arena, workspace.directories, workspace.statePath, *ssrPlus, true, edits).IsOk());
        CHECK_UINT(1, edits.Count());
        CHECK(edits.At(0).options[0].values[0].Equals(Base::TextView::FromCString("node_secret")));
    }

    // 原来的节被删除时返回 UNAVAILABLE，且错误说明不含密码
    workspace.WriteConfig("shadowsocksr",
        "config global 'global_cfg'\n"
        "\toption global_server 'nil'\n"
        "\toption run_mode 'router'\n");
    {
        Base::Arena arena(TEST_ARENA_CHUNK, TEST_ARENA_MAX);
        Base::Array<Platform::UciEdit> edits(arena);
        const Base::Status status = Platform::BuildProxySwitch(arena, workspace.directories, workspace.statePath, *ssrPlus, true, edits);
        CHECK(!status.IsOk());
        CHECK(status.code == Base::StatusCode::UNAVAILABLE);
        CHECK_TEXT("choose a server in LuCI first", status.message);
        CHECK(strstr(status.message, "FakeSecretValue123") == nullptr);
    }
}
