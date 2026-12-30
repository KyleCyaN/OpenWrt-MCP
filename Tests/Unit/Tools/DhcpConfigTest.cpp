// 工具 dhcp_config 的单元测试。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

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
#include "Tools/ConfigChange.h"
#include "Tools/Tool.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace Tools::DhcpConfig {

Base::Status ChangeDhcp(
    ToolContext& context,
    const Json::JsonValue& arguments,
    const ConfigChangeEnvironment* environment,
    Json::JsonWriter& result);

}

namespace {

const size_t TEST_ARENA_CHUNK = 65536;
const size_t TEST_ARENA_MAX = 4194304;
const size_t OUTPUT_LIMIT = 262144;

class FakeGuard final : public Policy::ToolGuard {
public:
    FakeGuard(const char* stateDir, Base::Arena& arena)
        : stateDirectory(stateDir),
          writePaths(arena),
          runPaths(arena),
          services(arena),
          ubusMethods(arena),
          probeTargets(arena),
          grants{&writePaths, &runPaths, &services, &ubusMethods, &probeTargets}
    {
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
    const char* stateDirectory;
    Base::Array<Base::TextView> writePaths;
    Base::Array<Base::TextView> runPaths;
    Base::Array<Base::TextView> services;
    Base::Array<Base::TextView> ubusMethods;
    Base::Array<Base::TextView> probeTargets;
    Policy::ToolGrants grants;
};

Base::Status FakeUbusCall(
    void*,
    const char*,
    const char* methodName,
    const char*,
    int,
    Base::TextBuffer& reply)
{
    if (strcmp(methodName, "create") == 0) {
        return reply.Append(Base::TextView::FromCString("{\"ubus_rpc_session\":\"0123456789abcdef0123456789abcdef\"}"));
    }
    if (strcmp(methodName, "apply") == 0) {
        return reply.Append(Base::TextView::FromCString("{\"handle\":\"dhcp-h1\",\"timeout\":60}"));
    }
    if (strcmp(methodName, "confirm") == 0) {
        return reply.Append(Base::TextView::FromCString("{\"state\":\"confirmed\"}"));
    }
    return reply.Append(Base::TextView::FromCString("{}"));
}

bool WriteTextFile(const char* path, const char* content)
{
    const int fileDesc = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fileDesc < 0) {
        return false;
    }
    const size_t len = strlen(content);
    const ssize_t written = write(fileDesc, content, len);
    close(fileDesc);
    return written >= 0 && static_cast<size_t>(written) == len;
}

bool CreateTempEnv(char* rootPath, size_t rootCap, char* configPath, size_t configCap, char* pendingPath, size_t pendingCap, char* statePath, size_t stateCap, char* snapPath, size_t snapCap)
{
    snprintf(rootPath, rootCap, "/tmp/openwrt-mcp-dhcp-XXXXXX");
    if (mkdtemp(rootPath) == nullptr) {
        return false;
    }
    int n = snprintf(configPath, configCap, "%s/config", rootPath);
    if (n < 0 || static_cast<size_t>(n) >= configCap) {
        return false;
    }
    n = snprintf(pendingPath, pendingCap, "%s/pending", rootPath);
    if (n < 0 || static_cast<size_t>(n) >= pendingCap) {
        return false;
    }
    n = snprintf(statePath, stateCap, "%s/state", rootPath);
    if (n < 0 || static_cast<size_t>(n) >= stateCap) {
        return false;
    }
    n = snprintf(snapPath, snapCap, "%s/snap", rootPath);
    if (n < 0 || static_cast<size_t>(n) >= snapCap) {
        return false;
    }
    if (mkdir(configPath, 0755) != 0 || mkdir(pendingPath, 0755) != 0 ||
        mkdir(statePath, 0755) != 0 || mkdir(snapPath, 0755) != 0) {
        return false;
    }
    char dhcpFile[512];
    n = snprintf(dhcpFile, sizeof(dhcpFile), "%s/dhcp", configPath);
    if (n < 0 || static_cast<size_t>(n) >= sizeof(dhcpFile)) {
        return false;
    }
    const char* initialDhcp =
        "config dhcp 'lan'\n"
        "\toption interface 'lan'\n"
        "\toption start '100'\n"
        "\toption limit '150'\n"
        "\toption leasetime '12h'\n"
        "\n"
        "config host 'nas'\n"
        "\toption name 'nas'\n"
        "\toption mac 'aa:bb:cc:dd:ee:01'\n"
        "\toption ip '192.168.1.50'\n";
    return WriteTextFile(dhcpFile, initialDhcp);
}

void RemoveTempEnv(const char* rootPath)
{
    char cmd[512];
    const int n = snprintf(cmd, sizeof(cmd), "rm -rf '%s'", rootPath);
    if (n > 0 && static_cast<size_t>(n) < sizeof(cmd)) {
        const int rc = system(cmd);
        (void)rc;
    }
}

const Tools::ToolSpec* FindSpec()
{
    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        if (strcmp(Tools::TOOL_CATALOG[index]->name, "dhcp_config") == 0) {
            return Tools::TOOL_CATALOG[index];
        }
    }
    return nullptr;
}

}

TEST_CASE(DhcpConfigSpecAndBasicValidation)
{
    const Tools::ToolSpec* spec = FindSpec();
    CHECK(spec != nullptr);
    if (spec == nullptr) {
        return;
    }
    CHECK(spec->risk == Tools::RiskLevel::DANGEROUS);

    Json::JsonDocument schemaDoc;
    CHECK(schemaDoc.Parse(Base::TextView::FromCString(spec->inputSchema)).IsOk());

    Base::Arena arena(TEST_ARENA_CHUNK, TEST_ARENA_MAX);
    Json::JsonDocument argDoc;
    CHECK(argDoc.Parse(Base::TextView::FromCString("{\"x\":1}")).IsOk());

    Tools::ToolContext context{arena, Base::TextView::FromCString("test"), 0, nullptr};
    Base::TextBuffer out(arena, OUTPUT_LIMIT);
    Json::JsonWriter writer(out);
    const Base::Status status = spec->handler(context, argDoc.Root(), writer);
    CHECK(status.code == Base::StatusCode::INVALID_ARGUMENT);

    Json::JsonDocument poolDoc;
    CHECK(poolDoc.Parse(Base::TextView::FromCString("{\"operation\":\"pool\",\"interface\":\"lan\",\"start\":120}")).IsOk());
    Base::TextBuffer out2(arena, OUTPUT_LIMIT);
    Json::JsonWriter writer2(out2);
    const Base::Status noGuardStatus = spec->handler(context, poolDoc.Root(), writer2);
    CHECK(noGuardStatus.code == Base::StatusCode::PERMISSION_DENIED);
}

TEST_CASE(DhcpConfigOperationsAndErrors)
{
    char root[256];
    char cfg[320];
    char pend[320];
    char state[320];
    char snap[320];
    CHECK(CreateTempEnv(root, sizeof(root), cfg, sizeof(cfg), pend, sizeof(pend), state, sizeof(state), snap, sizeof(snap)));

    Base::Arena arena(TEST_ARENA_CHUNK, TEST_ARENA_MAX);
    FakeGuard guard(state, arena);
    const Platform::UciDirectories dirs{cfg, pend};
    const Tools::ConfigChangeEnvironment env{&dirs, snap, FakeUbusCall, nullptr};
    Tools::ToolContext context{arena, Base::TextView::FromCString("test"), INT64_MAX, &guard};

    // 1. pool with ignore=true -> preview + warning
    {
        Json::JsonDocument argDoc;
        CHECK(argDoc.Parse(Base::TextView::FromCString(
            "{\"operation\":\"pool\",\"interface\":\"lan\",\"ignore\":true}")).IsOk());
        Base::TextBuffer out(arena, OUTPUT_LIMIT);
        Json::JsonWriter writer(out);
        CHECK(Tools::DhcpConfig::ChangeDhcp(context, argDoc.Root(), &env, writer).IsOk());
        CHECK(writer.Finish().IsOk());

        Json::JsonDocument resDoc;
        CHECK(resDoc.Parse(out.View()).IsOk());
        Json::JsonValue applied;
        CHECK(resDoc.Root().FindMember("applied", applied));
        bool isApplied = true;
        CHECK(applied.GetBool(isApplied) && !isApplied);

        Json::JsonValue warnings;
        CHECK(resDoc.Root().FindMember("warnings", warnings));
        CHECK(warnings.ItemCount() == 1);
        Json::JsonValue w0;
        CHECK(warnings.ItemAt(0, w0));
        Base::TextView w0Text{nullptr, 0};
        CHECK(w0.GetText(w0Text));
        CHECK(w0Text.Equals(Base::TextView::FromCString(
            "Devices on this interface will no longer get an address from this router.")));
    }

    // 2. lease_set duplicate mac / ip / multicast mac / invalid leasetime
    {
        Json::JsonDocument dupMacDoc;
        CHECK(dupMacDoc.Parse(Base::TextView::FromCString(
            "{\"operation\":\"lease_set\",\"name\":\"printer\",\"mac\":\"aa:bb:cc:dd:ee:01\",\"ip\":\"192.168.1.51\"}")).IsOk());
        Base::TextBuffer out(arena, OUTPUT_LIMIT);
        Json::JsonWriter writer(out);
        CHECK(Tools::DhcpConfig::ChangeDhcp(context, dupMacDoc.Root(), &env, writer).code == Base::StatusCode::INVALID_ARGUMENT);
    }
    {
        Json::JsonDocument dupIpDoc;
        CHECK(dupIpDoc.Parse(Base::TextView::FromCString(
            "{\"operation\":\"lease_set\",\"name\":\"printer\",\"mac\":\"aa:bb:cc:dd:ee:02\",\"ip\":\"192.168.1.50\"}")).IsOk());
        Base::TextBuffer out(arena, OUTPUT_LIMIT);
        Json::JsonWriter writer(out);
        CHECK(Tools::DhcpConfig::ChangeDhcp(context, dupIpDoc.Root(), &env, writer).code == Base::StatusCode::INVALID_ARGUMENT);
    }
    {
        Json::JsonDocument mcastDoc;
        CHECK(mcastDoc.Parse(Base::TextView::FromCString(
            "{\"operation\":\"lease_set\",\"name\":\"printer\",\"mac\":\"01:00:5e:00:00:01\",\"ip\":\"192.168.1.51\"}")).IsOk());
        Base::TextBuffer out(arena, OUTPUT_LIMIT);
        Json::JsonWriter writer(out);
        CHECK(Tools::DhcpConfig::ChangeDhcp(context, mcastDoc.Root(), &env, writer).code == Base::StatusCode::INVALID_ARGUMENT);
    }
    {
        Json::JsonDocument badLeaseDoc;
        CHECK(badLeaseDoc.Parse(Base::TextView::FromCString(
            "{\"operation\":\"pool\",\"interface\":\"lan\",\"leasetime\":\"12x\"}")).IsOk());
        Base::TextBuffer out(arena, OUTPUT_LIMIT);
        Json::JsonWriter writer(out);
        CHECK(Tools::DhcpConfig::ChangeDhcp(context, badLeaseDoc.Root(), &env, writer).code == Base::StatusCode::INVALID_ARGUMENT);
    }

    // 3. lease_set valid + confirm_code
    {
        Json::JsonDocument setDoc;
        CHECK(setDoc.Parse(Base::TextView::FromCString(
            "{\"operation\":\"lease_set\",\"name\":\"printer\",\"mac\":\"aa:bb:cc:dd:ee:02\",\"ip\":\"192.168.1.51\"}")).IsOk());
        Base::TextBuffer out(arena, OUTPUT_LIMIT);
        Json::JsonWriter writer(out);
        CHECK(Tools::DhcpConfig::ChangeDhcp(context, setDoc.Root(), &env, writer).IsOk());
        CHECK(writer.Finish().IsOk());

        Json::JsonDocument resDoc;
        CHECK(resDoc.Parse(out.View()).IsOk());
        Json::JsonValue codeVal;
        CHECK(resDoc.Root().FindMember("confirmCode", codeVal));
        Base::TextView codeView{nullptr, 0};
        CHECK(codeVal.GetText(codeView));

        char confirmJson[512];
        const int n = snprintf(confirmJson, sizeof(confirmJson),
            "{\"operation\":\"lease_set\",\"name\":\"printer\",\"mac\":\"aa:bb:cc:dd:ee:02\",\"ip\":\"192.168.1.51\",\"confirm_code\":\"%.*s\"}",
            static_cast<int>(codeView.length), codeView.data);
        CHECK(n > 0 && static_cast<size_t>(n) < sizeof(confirmJson));

        Json::JsonDocument confirmDoc;
        CHECK(confirmDoc.Parse(Base::TextView::FromCString(confirmJson)).IsOk());
        Base::TextBuffer out2(arena, OUTPUT_LIMIT);
        Json::JsonWriter writer2(out2);
        CHECK(Tools::DhcpConfig::ChangeDhcp(context, confirmDoc.Root(), &env, writer2).IsOk());
        CHECK(writer2.Finish().IsOk());

        Json::JsonDocument resDoc2;
        CHECK(resDoc2.Parse(out2.View()).IsOk());
        Json::JsonValue applied;
        CHECK(resDoc2.Root().FindMember("applied", applied));
        bool isApplied = false;
        CHECK(applied.GetBool(isApplied) && isApplied);
    }

    // 4. lease_remove
    {
        Json::JsonDocument remDoc;
        CHECK(remDoc.Parse(Base::TextView::FromCString(
            "{\"operation\":\"lease_remove\",\"name\":\"nas\"}")).IsOk());
        Base::TextBuffer out(arena, OUTPUT_LIMIT);
        Json::JsonWriter writer(out);
        CHECK(Tools::DhcpConfig::ChangeDhcp(context, remDoc.Root(), &env, writer).IsOk());
        CHECK(writer.Finish().IsOk());
    }

    RemoveTempEnv(root);
}

TEST_CASE(DhcpConfigMultiMacAndDuplicateName)
{
    char root[256];
    char cfg[320];
    char pend[320];
    char state[320];
    char snap[320];
    CHECK(CreateTempEnv(root, sizeof(root), cfg, sizeof(cfg), pend, sizeof(pend), state, sizeof(state), snap, sizeof(snap)));

    char dhcpFile[512];
    const int n = snprintf(dhcpFile, sizeof(dhcpFile), "%s/dhcp", cfg);
    CHECK(n > 0 && static_cast<size_t>(n) < sizeof(dhcpFile));
    const char* extraDhcp =
        "config host 'laptop'\n"
        "\toption name 'laptop'\n"
        "\tlist mac 'aa:bb:cc:dd:ee:10'\n"
        "\tlist mac 'aa:bb:cc:dd:ee:11'\n"
        "\toption ip '192.168.1.60'\n"
        "\n"
        "config host 'dup1'\n"
        "\toption name 'dup'\n"
        "\toption mac 'aa:bb:cc:dd:ee:20'\n"
        "\toption ip '192.168.1.61'\n"
        "\n"
        "config host 'dup2'\n"
        "\toption name 'dup'\n"
        "\toption mac 'aa:bb:cc:dd:ee:21'\n"
        "\toption ip '192.168.1.62'\n";
    CHECK(WriteTextFile(dhcpFile, extraDhcp));

    Base::Arena arena(TEST_ARENA_CHUNK, TEST_ARENA_MAX);
    FakeGuard guard(state, arena);
    const Platform::UciDirectories dirs{cfg, pend};
    const Tools::ConfigChangeEnvironment env{&dirs, snap, FakeUbusCall, nullptr};
    Tools::ToolContext context{arena, Base::TextView::FromCString("test"), INT64_MAX, &guard};

    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString(
            "{\"operation\":\"lease_set\",\"name\":\"tablet\",\"mac\":\"aa:bb:cc:dd:ee:11\",\"ip\":\"192.168.1.63\"}")).IsOk());
        Base::TextBuffer out(arena, OUTPUT_LIMIT);
        Json::JsonWriter writer(out);
        CHECK(Tools::DhcpConfig::ChangeDhcp(context, doc.Root(), &env, writer).code == Base::StatusCode::INVALID_ARGUMENT);
    }

    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString(
            "{\"operation\":\"lease_set\",\"name\":\"dup\",\"mac\":\"aa:bb:cc:dd:ee:22\",\"ip\":\"192.168.1.64\"}")).IsOk());
        Base::TextBuffer out(arena, OUTPUT_LIMIT);
        Json::JsonWriter writer(out);
        CHECK(Tools::DhcpConfig::ChangeDhcp(context, doc.Root(), &env, writer).code == Base::StatusCode::INVALID_ARGUMENT);
    }

    RemoveTempEnv(root);
}
