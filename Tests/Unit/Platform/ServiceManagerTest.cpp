// 服务管理的单元测试：合并脚本目录、自启链接与 procd 的 service list 回复。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Platform/ServiceManager.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

using Base::Arena;
using Base::Array;
using Base::Status;
using Base::TextView;
using Platform::BuildServiceList;
using Platform::ServiceDirectories;
using Platform::ServiceInfo;
using Platform::ServiceInstance;

namespace {
// 测试用内存池的块大小与总量上限
const size_t ARENA_CHUNK_BYTES = 4096;
const size_t ARENA_MAX_BYTES = 1048576;

// 测试用临时目录树：在 /tmp 下创建 scripts 与 links 两个目录，析构时删除
class TempServiceTree {
public:
    TempServiceTree() { treePath[0] = '\0'; }

    ~TempServiceTree()
    {
        Remove();
    }

    // 创建目录树，失败返回 false
    bool Create()
    {
        char rootBuffer[256];
        memset(rootBuffer, 0, sizeof(rootBuffer));
        const int rootWritten = snprintf(rootBuffer, sizeof(rootBuffer), "/tmp/openwrt-mcp-svc-XXXXXX");
        if (rootWritten < 0 || static_cast<size_t>(rootWritten) >= sizeof(rootBuffer)
            || mkdtemp(rootBuffer) == nullptr) {
            return false;
        }
        memset(treePath, 0, sizeof(treePath));
        const int pathWritten = snprintf(treePath, sizeof(treePath), "%s", rootBuffer);
        if (pathWritten < 0 || static_cast<size_t>(pathWritten) >= sizeof(treePath)) {
            treePath[0] = '\0';
            return false;
        }
        if (mkdir(ScriptsPath(), 0700) != 0) {
            return false;
        }
        if (mkdir(LinksPath(), 0700) != 0) {
            return false;
        }
        return true;
    }

    // 脚本目录的路径
    const char* ScriptsPath()
    {
        const int written = snprintf(scriptsPath, sizeof(scriptsPath), "%s/scripts", treePath);
        if (written < 0 || static_cast<size_t>(written) >= sizeof(scriptsPath)) {
            scriptsPath[0] = '\0';
        }
        return scriptsPath;
    }

    // 自启链接目录的路径
    const char* LinksPath()
    {
        const int written = snprintf(linksPath, sizeof(linksPath), "%s/links", treePath);
        if (written < 0 || static_cast<size_t>(written) >= sizeof(linksPath)) {
            linksPath[0] = '\0';
        }
        return linksPath;
    }

    // 拼出目录下的文件路径；放不下时得到空字符串
    static void JoinPath(char* output, size_t outputBytes, const char* directory, const char* fileName)
    {
        const int written = snprintf(output, outputBytes, "%s/%s", directory, fileName);
        if (written < 0 || static_cast<size_t>(written) >= outputBytes) {
            output[0] = '\0';
        }
    }

    // 写入文件并设权限，失败返回 false
    static bool WriteText(const char* filePath, const char* content, mode_t mode)
    {
        FILE* file = fopen(filePath, "wb");
        if (file == nullptr) {
            return false;
        }
        const size_t length = strlen(content);
        const size_t written = fwrite(content, 1, length, file);
        const int closeResult = fclose(file);
        if (written != length || closeResult != 0) {
            return false;
        }
        return chmod(filePath, mode) == 0;
    }

    // 删除临时目录里的测试文件与目录
    void Remove()
    {
        if (treePath[0] == '\0') {
            return;
        }
        const char* scriptNames[] = { "network", "dnsmasq", "firewall", "notes" };
        for (size_t index = 0; index < 4; ++index) {
            char filePath[512];
            JoinPath(filePath, sizeof(filePath), ScriptsPath(), scriptNames[index]);
            unlink(filePath);
        }
        const char* linkNames[] = { "S20network", "S19dnsmasq", "K90network", "S99missing" };
        for (size_t index = 0; index < 4; ++index) {
            char filePath[512];
            JoinPath(filePath, sizeof(filePath), LinksPath(), linkNames[index]);
            unlink(filePath);
        }
        rmdir(ScriptsPath());
        rmdir(LinksPath());
        rmdir(treePath);
        treePath[0] = '\0';
    }

private:
    char treePath[256];
    char scriptsPath[512];
    char linksPath[512];
};

// 构造测试用的目录与脚本
bool PrepareDirectories(TempServiceTree& tree)
{
    if (!tree.Create()) {
        return false;
    }
    const char* scriptNames[] = { "network", "dnsmasq", "firewall", "notes" };
    for (size_t index = 0; index < 4; ++index) {
        char filePath[512];
        TempServiceTree::JoinPath(filePath, sizeof(filePath), tree.ScriptsPath(), scriptNames[index]);
        const mode_t mode = index == 3 ? static_cast<mode_t>(0644) : static_cast<mode_t>(0755);
        if (!TempServiceTree::WriteText(filePath, "#!/bin/sh\n", mode)) {
            return false;
        }
    }
    const char* linkNames[] = { "S20network", "S19dnsmasq", "K90network", "S99missing" };
    for (size_t index = 0; index < 4; ++index) {
        char filePath[512];
        TempServiceTree::JoinPath(filePath, sizeof(filePath), tree.LinksPath(), linkNames[index]);
        if (!TempServiceTree::WriteText(filePath, "", 0644)) {
            return false;
        }
    }
    return true;
}

// procd 的 service list 回复
const char* const SERVICE_LIST_JSON =
    "{"
    "\"dnsmasq\":{\"instances\":{\"instance1\":{\"running\":true,\"pid\":100,"
    "\"command\":[\"/usr/sbin/dnsmasq\",\"-f\"],\"env\":{\"SECRET\":\"FakeSecretValue123\"},"
    "\"data\":{\"SECRET\":\"FakeSecretValue123\"}}}},"
    "\"firewall\":{}"
    ",\"custom\":{\"instances\":{\"instance2\":{\"running\":false,\"pid\":0,\"exit_code\":1}}}"
    "}";

// 查找服务，找不到返回 nullptr
const ServiceInfo* FindService(const Array<ServiceInfo>& services, const char* name)
{
    TextView wanted = TextView::FromCString(name);
    for (size_t index = 0; index < services.Count(); ++index) {
        if (services.At(index).name.Equals(wanted)) {
            return &services.At(index);
        }
    }
    return nullptr;
}
}

TEST_CASE(ServiceManagerBuildList)
{
    TempServiceTree tree;
    CHECK(PrepareDirectories(tree));
    ServiceDirectories directories = { tree.ScriptsPath(), tree.LinksPath() };

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    Array<ServiceInfo> services(arena);
    Status status = BuildServiceList(arena, directories, TextView::FromCString(SERVICE_LIST_JSON), services);
    CHECK(status.IsOk());
    CHECK_UINT(4, services.Count());
    CHECK(services.At(0).name.Equals(TextView::FromCString("custom")));
    CHECK(services.At(1).name.Equals(TextView::FromCString("dnsmasq")));
    CHECK(services.At(2).name.Equals(TextView::FromCString("firewall")));
    CHECK(services.At(3).name.Equals(TextView::FromCString("network")));

    // 只有 procd 里有、没有脚本的服务
    const ServiceInfo* custom = FindService(services, "custom");
    CHECK(custom != nullptr);
    if (custom != nullptr) {
        CHECK(!custom->hasScript);
        CHECK(!custom->isEnabled);
        CHECK_INT(-1, custom->startOrder);
        CHECK(custom->isRegistered);
        CHECK(!custom->isRunning);
        CHECK_UINT(1, custom->instanceCount);
        CHECK(custom->instances != nullptr);
        if (custom->instances != nullptr) {
            const ServiceInstance& instance = custom->instances[0];
            CHECK(instance.name.Equals(TextView::FromCString("instance2")));
            CHECK(!instance.isRunning);
            CHECK_INT(0, instance.pid);
            CHECK(instance.hasExitCode);
            CHECK_INT(1, instance.exitCode);
            CHECK_UINT(0, instance.commandCount);
        }
    }

    // dnsmasq：有脚本、自启序号 19、在运行、两个参数
    const ServiceInfo* dnsmasq = FindService(services, "dnsmasq");
    CHECK(dnsmasq != nullptr);
    if (dnsmasq != nullptr) {
        CHECK(dnsmasq->hasScript);
        CHECK(dnsmasq->isEnabled);
        CHECK_INT(19, dnsmasq->startOrder);
        CHECK(dnsmasq->isRegistered);
        CHECK(dnsmasq->isRunning);
        CHECK_UINT(1, dnsmasq->instanceCount);
        CHECK(dnsmasq->instances != nullptr);
        if (dnsmasq->instances != nullptr) {
            const ServiceInstance& instance = dnsmasq->instances[0];
            CHECK(instance.name.Equals(TextView::FromCString("instance1")));
            CHECK(instance.isRunning);
            CHECK_INT(100, instance.pid);
            CHECK(!instance.hasExitCode);
            CHECK_INT(0, instance.exitCode);
            CHECK_UINT(2, instance.commandCount);
            CHECK(instance.command != nullptr);
            if (instance.command != nullptr) {
                CHECK(instance.command[0].Equals(TextView::FromCString("/usr/sbin/dnsmasq")));
                CHECK(instance.command[1].Equals(TextView::FromCString("-f")));
            }
        }
    }

    // firewall：没有 instances
    const ServiceInfo* firewall = FindService(services, "firewall");
    CHECK(firewall != nullptr);
    if (firewall != nullptr) {
        CHECK(firewall->hasScript);
        CHECK(!firewall->isEnabled);
        CHECK_INT(-1, firewall->startOrder);
        CHECK(firewall->isRegistered);
        CHECK(!firewall->isRunning);
        CHECK_UINT(0, firewall->instanceCount);
        CHECK(firewall->instances == nullptr);
    }

    // network：自启序号 20，K90network 忽略
    const ServiceInfo* network = FindService(services, "network");
    CHECK(network != nullptr);
    if (network != nullptr) {
        CHECK(network->hasScript);
        CHECK(network->isEnabled);
        CHECK_INT(20, network->startOrder);
        CHECK(!network->isRegistered);
        CHECK(!network->isRunning);
        CHECK_UINT(0, network->instanceCount);
    }

    // 没有执行权限的 notes 与没有脚本的 S99missing 都不在列表里
    CHECK(FindService(services, "notes") == nullptr);
    CHECK(FindService(services, "missing") == nullptr);

    tree.Remove();
}

TEST_CASE(ServiceManagerWithoutRunState)
{
    TempServiceTree tree;
    CHECK(PrepareDirectories(tree));
    ServiceDirectories directories = { tree.ScriptsPath(), tree.LinksPath() };

    // 空回复
    {
        Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
        Array<ServiceInfo> services(arena);
        CHECK(BuildServiceList(arena, directories, TextView::FromCString(""), services).IsOk());
        CHECK_UINT(3, services.Count());
        CHECK(services.At(0).name.Equals(TextView::FromCString("dnsmasq")));
        CHECK(services.At(1).name.Equals(TextView::FromCString("firewall")));
        CHECK(services.At(2).name.Equals(TextView::FromCString("network")));
        CHECK(!services.At(0).isRegistered);
        CHECK(!services.At(0).isRunning);
        CHECK_INT(19, services.At(0).startOrder);
    }

    // 坏回复当作没有数据
    {
        Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
        Array<ServiceInfo> services(arena);
        CHECK(BuildServiceList(arena, directories, TextView::FromCString("{bad json"), services).IsOk());
        CHECK_UINT(3, services.Count());
        CHECK(services.At(0).name.Equals(TextView::FromCString("dnsmasq")));
        CHECK(services.At(1).name.Equals(TextView::FromCString("firewall")));
        CHECK(services.At(2).name.Equals(TextView::FromCString("network")));
    }

    tree.Remove();
}
