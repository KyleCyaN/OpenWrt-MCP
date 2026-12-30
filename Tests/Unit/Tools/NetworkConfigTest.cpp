// NetworkConfig 工具单元测试。
// SPDX-License-Identifier: GPL-3.0-only
#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/UciRollback.h"
#include "Platform/UciStore.h"
#include "Policy/ToolGuard.h"
#include "Support/TestFramework.h"
#include "Tools/ConfigChange.h"
#include "Tools/Tool.h"

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace Tools::NetworkConfig {
Base::Status ChangeNetwork(
    ToolContext& context,
    const Json::JsonValue& arguments,
    const ConfigChangeEnvironment* environment,
    Json::JsonWriter& result);
extern const ToolSpec SPEC;
}

namespace {

class FakeToolGuard : public Policy::ToolGuard {
public:
    FakeToolGuard(Base::Arena& arena, const char* stateDir)
        : writePaths(arena), runPaths(arena), services(arena), ubusMethods(arena), probeTargets(arena),
          stateDirectory(stateDir), auditBuffer(arena, 4096)
    {
        grants.writePaths = &writePaths;
        grants.runPaths = &runPaths;
        grants.services = &services;
        grants.ubusMethods = &ubusMethods;
        grants.probeTargets = &probeTargets;
    }

    const Policy::ToolGrants& Grants() const override { return grants; }
    const char* StateDirectory() const override { return stateDirectory; }
    void RecordDetail(const char* toolName, Base::TextView clientName, Base::TextView detail) override
    {
        (void)toolName;
        (void)clientName;
        (void)auditBuffer.Append(detail);
        (void)auditBuffer.Append(Base::TextView::FromCString("\n"));
    }

    Base::TextView AuditText() const { return auditBuffer.View(); }

private:
    Base::Array<Base::TextView> writePaths;
    Base::Array<Base::TextView> runPaths;
    Base::Array<Base::TextView> services;
    Base::Array<Base::TextView> ubusMethods;
    Base::Array<Base::TextView> probeTargets;
    Policy::ToolGrants grants{};
    const char* stateDirectory;
    Base::TextBuffer auditBuffer;
};

struct FakeUbusState {
    Base::Arena* arena;
    Base::TextBuffer lastArgs;
    explicit FakeUbusState(Base::Arena& a) : arena(&a), lastArgs(a, 16384) {}
};

Base::Status FakeUbusCall(
    void* context,
    const char* objectName,
    const char* methodName,
    const char* argumentsJson,
    int timeoutMs,
    Base::TextBuffer& reply)
{
    (void)objectName;
    (void)timeoutMs;
    FakeUbusState* state = static_cast<FakeUbusState*>(context);
    if (state != nullptr && argumentsJson != nullptr) {
        (void)state->lastArgs.Append(Base::TextView::FromCString(argumentsJson));
        (void)state->lastArgs.Append(Base::TextView::FromCString("\n"));
    }
    if (strcmp(methodName, "apply") == 0) {
        return reply.Append(Base::TextView::FromCString("{\"handle\":\"h123\"}"));
    }
    return reply.Append(Base::TextView::FromCString("{}"));
}

bool WriteTextFile(const char* path, const char* content)
{
    FILE* file = fopen(path, "wb");
    if (file == nullptr) {
        return false;
    }
    const size_t len = strlen(content);
    const size_t written = fwrite(content, 1, len, file);
    fclose(file);
    return written == len;
}

void RemoveDirectoryRecursive(const char* path)
{
    DIR* dir = opendir(path);
    if (dir == nullptr) {
        return;
    }
    struct dirent* entry = nullptr;
    while ((entry = readdir(dir)) != nullptr) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        char child[512];
        const int written = snprintf(child, sizeof(child), "%s/%s", path, entry->d_name);
        if (written < 0 || static_cast<size_t>(written) >= sizeof(child)) {
            continue;
        }
        struct stat st{};
        if (lstat(child, &st) == 0 && S_ISDIR(st.st_mode)) {
            RemoveDirectoryRecursive(child);
        } else {
            unlink(child);
        }
    }
    closedir(dir);
    rmdir(path);
}

bool CreateTempEnv(
    char* rootBuf,
    size_t rootBufSize,
    char* configDir,
    size_t configDirSize,
    char* pendingDir,
    size_t pendingDirSize,
    char* stateDir,
    size_t stateDirSize,
    char* snapDir,
    size_t snapDirSize)
{
    const int rootWritten = snprintf(rootBuf, rootBufSize, "/tmp/openwrt-mcp-netcfg-XXXXXX");
    if (rootWritten < 0 || static_cast<size_t>(rootWritten) >= rootBufSize) {
        return false;
    }
    if (mkdtemp(rootBuf) == nullptr) {
        return false;
    }
    if (snprintf(configDir, configDirSize, "%s/config", rootBuf) < 0 ||
        snprintf(pendingDir, pendingDirSize, "%s/pending", rootBuf) < 0 ||
        snprintf(stateDir, stateDirSize, "%s/state", rootBuf) < 0 ||
        snprintf(snapDir, snapDirSize, "%s/snap", rootBuf) < 0) {
        return false;
    }
    return mkdir(configDir, 0700) == 0 &&
           mkdir(pendingDir, 0700) == 0 &&
           mkdir(stateDir, 0700) == 0 &&
           mkdir(snapDir, 0700) == 0;
}

const char* const BASE_NETWORK_UCI =
    "config interface 'loopback'\n"
    "\toption proto 'loopback'\n"
    "\toption ipaddr '127.0.0.1'\n"
    "\n"
    "config interface 'lan'\n"
    "\toption proto 'static'\n"
    "\toption ipaddr '192.168.1.1'\n"
    "\toption netmask '255.255.255.0'\n"
    "\n"
    "config interface 'wan'\n"
    "\toption proto 'dhcp'\n"
    "\n"
    "config interface 'wg0'\n"
    "\toption proto 'wireguard'\n"
    "\n"
    "config device 'br_lan'\n"
    "\toption name 'br-lan'\n"
    "\toption type 'bridge'\n"
    "\tlist ports 'lan1'\n"
    "\tlist ports 'lan2'\n"
    "\tlist ports 'lan3'\n"
    "\n"
    "config bridge-vlan 'vlan1'\n"
    "\toption device 'br-lan'\n"
    "\toption vlan '1'\n"
    "\tlist ports 'lan1:u*'\n"
    "\tlist ports 'lan2:t'\n";

const char* const SWCONFIG_NETWORK_UCI =
    "config interface 'lan'\n"
    "\toption proto 'static'\n"
    "\toption ipaddr '192.168.1.1'\n"
    "\toption netmask '255.255.255.0'\n"
    "\n"
    "config switch_vlan 'eth0_1'\n"
    "\toption device 'switch0'\n"
    "\toption vlan '1'\n"
    "\toption ports '0 1 6t'\n"
    "\n"
    "config switch_vlan 'eth0_2'\n"
    "\toption device 'switch0'\n"
    "\toption vlan '2'\n"
    "\toption ports '2 6t'\n";

} // namespace

TEST_CASE(NetworkConfig_SpecMetadataAndSchema)
{
    bool found = false;
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        if (strcmp(Tools::TOOL_CATALOG[index]->name, "network_config") == 0) {
            found = true;
            break;
        }
    }
    CHECK(found);
    CHECK(Tools::NetworkConfig::SPEC.risk == Tools::RiskLevel::DANGEROUS);

    Json::JsonDocument schemaDoc;
    CHECK(schemaDoc.Parse(Base::TextView::FromCString(Tools::NetworkConfig::SPEC.inputSchema)).IsOk());

    Base::Arena arena(65536, 1048576);
    FakeToolGuard guard(arena, "/tmp");
    Tools::ToolContext ctx{arena, Base::TextView::FromCString("test"), 0, &guard};
    Json::JsonDocument argDoc;
    CHECK(argDoc.Parse(Base::TextView::FromCString("{\"x\":1}")).IsOk());
    Base::TextBuffer outBuf(arena, 262144);
    Json::JsonWriter writer(outBuf);
    const Base::Status st = Tools::NetworkConfig::ChangeNetwork(ctx, argDoc.Root(), nullptr, writer);
    CHECK(st.code == Base::StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(NetworkConfig_RequiresGuard)
{
    Base::Arena arena(65536, 1048576);
    Tools::ToolContext ctx{arena, Base::TextView::FromCString("test"), 0, nullptr};
    Json::JsonDocument argDoc;
    CHECK(argDoc.Parse(Base::TextView::FromCString("{\"operation\":\"interface\",\"interface\":\"lan\",\"proto\":\"dhcp\"}")).IsOk());
    Base::TextBuffer outBuf(arena, 262144);
    Json::JsonWriter writer(outBuf);
    const Base::Status st = Tools::NetworkConfig::ChangeNetwork(ctx, argDoc.Root(), nullptr, writer);
    CHECK(st.code == Base::StatusCode::PERMISSION_DENIED);
}

TEST_CASE(NetworkConfig_InterfaceValidationAndPppoeSecret)
{
    char root[128], cfgDir[256], pendDir[256], stateDir[256], snapDir[256];
    CHECK(CreateTempEnv(root, sizeof(root), cfgDir, sizeof(cfgDir), pendDir, sizeof(pendDir), stateDir, sizeof(stateDir), snapDir, sizeof(snapDir)));

    char netPath[300];
    CHECK(snprintf(netPath, sizeof(netPath), "%s/network", cfgDir) > 0);
    CHECK(WriteTextFile(netPath, BASE_NETWORK_UCI));

    Platform::UciDirectories dirs{cfgDir, pendDir};
    Base::Arena arena(65536, 4194304);
    FakeUbusState ubusState(arena);
    Tools::ConfigChangeEnvironment env{&dirs, snapDir, FakeUbusCall, &ubusState};
    FakeToolGuard guard(arena, stateDir);
    Tools::ToolContext ctx{arena, Base::TextView::FromCString("test"), 0, &guard};

    // loopback 拒绝
    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString("{\"operation\":\"interface\",\"interface\":\"loopback\",\"proto\":\"dhcp\"}")).IsOk());
        Base::TextBuffer outBuf(arena, 262144);
        Json::JsonWriter writer(outBuf);
        CHECK(Tools::NetworkConfig::ChangeNetwork(ctx, doc.Root(), &env, writer).code == Base::StatusCode::INVALID_ARGUMENT);
    }

    // wireguard 拒绝
    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString("{\"operation\":\"interface\",\"interface\":\"wg0\",\"proto\":\"dhcp\"}")).IsOk());
        Base::TextBuffer outBuf(arena, 262144);
        Json::JsonWriter writer(outBuf);
        CHECK(Tools::NetworkConfig::ChangeNetwork(ctx, doc.Root(), &env, writer).code == Base::StatusCode::INVALID_ARGUMENT);
    }

    // static 缺地址（从 dhcp 切到 static 且不给 ipaddr）
    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString("{\"operation\":\"interface\",\"interface\":\"wan\",\"proto\":\"static\"}")).IsOk());
        Base::TextBuffer outBuf(arena, 262144);
        Json::JsonWriter writer(outBuf);
        CHECK(Tools::NetworkConfig::ChangeNetwork(ctx, doc.Root(), &env, writer).code == Base::StatusCode::INVALID_ARGUMENT);
    }

    // dhcp 预览成功
    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString("{\"operation\":\"interface\",\"interface\":\"lan\",\"proto\":\"dhcp\"}")).IsOk());
        Base::TextBuffer outBuf(arena, 262144);
        Json::JsonWriter writer(outBuf);
        CHECK(Tools::NetworkConfig::ChangeNetwork(ctx, doc.Root(), &env, writer).IsOk());
        CHECK(writer.Finish().IsOk());
    }

    // pppoe 密码不出现在预览结果和审计里
    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString("{\"operation\":\"interface\",\"interface\":\"wan\",\"proto\":\"pppoe\",\"username\":\"user1\",\"password\":\"FakeSecretValue123\"}")).IsOk());
        Base::TextBuffer outBuf(arena, 262144);
        Json::JsonWriter writer(outBuf);
        CHECK(Tools::NetworkConfig::ChangeNetwork(ctx, doc.Root(), &env, writer).IsOk());
        CHECK(writer.Finish().IsOk());
        size_t pos = 0;
        CHECK(!outBuf.View().Find(Base::TextView::FromCString("FakeSecretValue123"), pos));
        CHECK(!guard.AuditText().Find(Base::TextView::FromCString("FakeSecretValue123"), pos));
    }

    RemoveDirectoryRecursive(root);
}

TEST_CASE(NetworkConfig_DsaAndSwconfigVlanPorts)
{
    char root[128], cfgDir[256], pendDir[256], stateDir[256], snapDir[256];
    CHECK(CreateTempEnv(root, sizeof(root), cfgDir, sizeof(cfgDir), pendDir, sizeof(pendDir), stateDir, sizeof(stateDir), snapDir, sizeof(snapDir)));

    char netPath[300];
    CHECK(snprintf(netPath, sizeof(netPath), "%s/network", cfgDir) > 0);
    Platform::UciDirectories dirs{cfgDir, pendDir};
    Base::Arena arena(65536, 4194304);
    FakeUbusState ubusState(arena);
    Tools::ConfigChangeEnvironment env{&dirs, snapDir, FakeUbusCall, &ubusState};
    FakeToolGuard guard(arena, stateDir);
    Tools::ToolContext ctx{arena, Base::TextView::FromCString("test"), 0, &guard};

    // DSA 模式：写 BASE_NETWORK_UCI
    CHECK(WriteTextFile(netPath, BASE_NETWORK_UCI));

    // 不存在的 DSA 端口拒绝
    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString("{\"operation\":\"vlan_ports\",\"vlan\":1,\"ports\":[{\"port\":\"lan99\",\"tagged\":false}]}")).IsOk());
        Base::TextBuffer outBuf(arena, 262144);
        Json::JsonWriter writer(outBuf);
        CHECK(Tools::NetworkConfig::ChangeNetwork(ctx, doc.Root(), &env, writer).code == Base::StatusCode::INVALID_ARGUMENT);
    }

    // DSA 正常预览
    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString("{\"operation\":\"vlan_ports\",\"vlan\":1,\"ports\":[{\"port\":\"lan1\",\"tagged\":false},{\"port\":\"lan3\",\"tagged\":true}]}")).IsOk());
        Base::TextBuffer outBuf(arena, 262144);
        Json::JsonWriter writer(outBuf);
        CHECK(Tools::NetworkConfig::ChangeNetwork(ctx, doc.Root(), &env, writer).IsOk());
        CHECK(writer.Finish().IsOk());
        size_t pos = 0;
        CHECK(outBuf.View().Find(Base::TextView::FromCString("lan1:u* lan3:t"), pos));
    }

    // swconfig 模式
    CHECK(WriteTextFile(netPath, SWCONFIG_NETWORK_UCI));

    // 去掉 CPU 端口 6 拒绝
    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString("{\"operation\":\"vlan_ports\",\"vlan\":1,\"ports\":[{\"port\":\"0\",\"tagged\":false}]}")).IsOk());
        Base::TextBuffer outBuf(arena, 262144);
        Json::JsonWriter writer(outBuf);
        CHECK(Tools::NetworkConfig::ChangeNetwork(ctx, doc.Root(), &env, writer).code == Base::StatusCode::INVALID_ARGUMENT);
    }

    // swconfig 正常预览
    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString("{\"operation\":\"vlan_ports\",\"vlan\":1,\"ports\":[{\"port\":\"0\",\"tagged\":false},{\"port\":\"6\",\"tagged\":true}]}")).IsOk());
        Base::TextBuffer outBuf(arena, 262144);
        Json::JsonWriter writer(outBuf);
        CHECK(Tools::NetworkConfig::ChangeNetwork(ctx, doc.Root(), &env, writer).IsOk());
        CHECK(writer.Finish().IsOk());
        size_t pos = 0;
        CHECK(outBuf.View().Find(Base::TextView::FromCString("0 6t"), pos));
    }

    // 没有 VLAN 配置
    CHECK(WriteTextFile(netPath, "config interface 'lan'\n\toption proto 'dhcp'\n"));
    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString("{\"operation\":\"vlan_ports\",\"vlan\":1,\"ports\":[{\"port\":\"0\",\"tagged\":false}]}")).IsOk());
        Base::TextBuffer outBuf(arena, 262144);
        Json::JsonWriter writer(outBuf);
        CHECK(Tools::NetworkConfig::ChangeNetwork(ctx, doc.Root(), &env, writer).code == Base::StatusCode::UNAVAILABLE);
    }

    RemoveDirectoryRecursive(root);
}

TEST_CASE(NetworkConfig_VlanEdgeCases)
{
    char root[128], cfgDir[256], pendDir[256], stateDir[256], snapDir[256];
    CHECK(CreateTempEnv(root, sizeof(root), cfgDir, sizeof(cfgDir), pendDir, sizeof(pendDir), stateDir, sizeof(stateDir), snapDir, sizeof(snapDir)));

    char netPath[300];
    CHECK(snprintf(netPath, sizeof(netPath), "%s/network", cfgDir) > 0);
    Platform::UciDirectories dirs{cfgDir, pendDir};
    Base::Arena arena(65536, 4194304);
    FakeUbusState ubusState(arena);
    Tools::ConfigChangeEnvironment env{&dirs, snapDir, FakeUbusCall, &ubusState};
    FakeToolGuard guard(arena, stateDir);
    Tools::ToolContext ctx{arena, Base::TextView::FromCString("test"), 0, &guard};

    // 1. swconfig 重复端口（"1" 和 "01" 算相同）
    CHECK(WriteTextFile(netPath, SWCONFIG_NETWORK_UCI));
    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString("{\"operation\":\"vlan_ports\",\"vlan\":1,\"ports\":[{\"port\":\"1\",\"tagged\":false},{\"port\":\"01\",\"tagged\":true},{\"port\":\"6\",\"tagged\":true}]}")).IsOk());
        Base::TextBuffer outBuf(arena, 262144);
        Json::JsonWriter writer(outBuf);
        const Base::Status st = Tools::NetworkConfig::ChangeNetwork(ctx, doc.Root(), &env, writer);
        CHECK(st.code == Base::StatusCode::INVALID_ARGUMENT);
    }

    // 2a. DSA 多个匹配 VLAN
    CHECK(WriteTextFile(netPath,
        "config bridge-vlan 'v1a'\n\toption device 'br-lan'\n\toption vlan '1'\n"
        "config bridge-vlan 'v1b'\n\toption device 'br-wan'\n\toption vlan '1'\n"));
    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString("{\"operation\":\"vlan_ports\",\"vlan\":1,\"ports\":[{\"port\":\"lan1\",\"tagged\":false}]}")).IsOk());
        Base::TextBuffer outBuf(arena, 262144);
        Json::JsonWriter writer(outBuf);
        const Base::Status st = Tools::NetworkConfig::ChangeNetwork(ctx, doc.Root(), &env, writer);
        CHECK(st.code == Base::StatusCode::UNAVAILABLE);
    }

    // 2b. swconfig 多个匹配 VLAN
    CHECK(WriteTextFile(netPath,
        "config switch_vlan 'sw0_1'\n\toption device 'switch0'\n\toption vlan '1'\n\toption ports '0 6t'\n"
        "config switch_vlan 'sw1_1'\n\toption device 'switch1'\n\toption vid '1'\n\toption ports '1 6t'\n"));
    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString("{\"operation\":\"vlan_ports\",\"vlan\":1,\"ports\":[{\"port\":\"0\",\"tagged\":false},{\"port\":\"6\",\"tagged\":true}]}")).IsOk());
        Base::TextBuffer outBuf(arena, 262144);
        Json::JsonWriter writer(outBuf);
        const Base::Status st = Tools::NetworkConfig::ChangeNetwork(ctx, doc.Root(), &env, writer);
        CHECK(st.code == Base::StatusCode::UNAVAILABLE);
    }

    // 3. bridge-vlan 没有 device 选项
    CHECK(WriteTextFile(netPath,
        "config device 'br_lan'\n\toption name 'br-lan'\n\tlist ports 'lan1'\n"
        "config bridge-vlan 'v1'\n\toption vlan '1'\n"));
    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString("{\"operation\":\"vlan_ports\",\"vlan\":1,\"ports\":[{\"port\":\"lan1\",\"tagged\":false}]}")).IsOk());
        Base::TextBuffer outBuf(arena, 262144);
        Json::JsonWriter writer(outBuf);
        const Base::Status st = Tools::NetworkConfig::ChangeNetwork(ctx, doc.Root(), &env, writer);
        CHECK(st.code == Base::StatusCode::UNAVAILABLE);
    }

    RemoveDirectoryRecursive(root);
}
