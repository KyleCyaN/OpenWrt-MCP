// 工具 firewall_config 的单元测试。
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

namespace Tools::FirewallConfig {

Base::Status ChangeFirewall(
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
    if (strcmp(methodName, "apply") == 0) {
        return reply.Append(Base::TextView::FromCString("{\"handle\":\"fw-h1\",\"timeout\":60}"));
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
    snprintf(rootPath, rootCap, "/tmp/openwrt-mcp-fw-XXXXXX");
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
    char fwFile[512];
    n = snprintf(fwFile, sizeof(fwFile), "%s/firewall", configPath);
    if (n < 0 || static_cast<size_t>(n) >= sizeof(fwFile)) {
        return false;
    }
    const char* initialFw =
        "config zone 'zone_lan'\n"
        "\toption name 'lan'\n"
        "\tlist network 'lan'\n"
        "\n"
        "config zone 'zone_wan'\n"
        "\toption name 'wan'\n"
        "\tlist network 'wan'\n"
        "\toption masq '1'\n"
        "\n"
        "config zone 'zone_ext'\n"
        "\toption name 'ext'\n"
        "\toption masq '1'\n"
        "\n"
        "config rule 'allow_ping'\n"
        "\toption name 'Allow-Ping'\n"
        "\toption src 'wan'\n"
        "\toption proto 'icmp'\n"
        "\toption target 'ACCEPT'\n";
    return WriteTextFile(fwFile, initialFw);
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
        if (strcmp(Tools::TOOL_CATALOG[index]->name, "firewall_config") == 0) {
            return Tools::TOOL_CATALOG[index];
        }
    }
    return nullptr;
}

}

TEST_CASE(FirewallConfigSpecAndBasicValidation)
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
    CHECK(spec->handler(context, argDoc.Root(), writer).code == Base::StatusCode::INVALID_ARGUMENT);

    Json::JsonDocument ruleDoc;
    CHECK(ruleDoc.Parse(Base::TextView::FromCString(
        "{\"operation\":\"rule_add\",\"name\":\"r1\",\"src\":\"lan\",\"proto\":\"tcp\",\"target\":\"ACCEPT\"}")).IsOk());
    Base::TextBuffer out2(arena, OUTPUT_LIMIT);
    Json::JsonWriter writer2(out2);
    CHECK(spec->handler(context, ruleDoc.Root(), writer2).code == Base::StatusCode::PERMISSION_DENIED);
}

TEST_CASE(FirewallConfigWarningsAndValidation)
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

    // 1. Allow from lan -> no internet warning
    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString(
            "{\"operation\":\"rule_add\",\"name\":\"lan_http\",\"src\":\"lan\",\"proto\":\"tcp\",\"dest_port\":\"80\",\"target\":\"ACCEPT\"}")).IsOk());
        Base::TextBuffer out(arena, OUTPUT_LIMIT);
        Json::JsonWriter writer(out);
        CHECK(Tools::FirewallConfig::ChangeFirewall(context, doc.Root(), &env, writer).IsOk());
        CHECK(writer.Finish().IsOk());

        Json::JsonDocument resDoc;
        CHECK(resDoc.Parse(out.View()).IsOk());
        Json::JsonValue warnings;
        CHECK(resDoc.Root().FindMember("warnings", warnings));
        CHECK(warnings.ItemCount() == 0);
    }

    // 2. Allow from wan port 22 -> 2 warnings
    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString(
            "{\"operation\":\"rule_add\",\"name\":\"wan_ssh\",\"src\":\"wan\",\"proto\":\"tcp\",\"dest_port\":\"22\",\"target\":\"ACCEPT\"}")).IsOk());
        Base::TextBuffer out(arena, OUTPUT_LIMIT);
        Json::JsonWriter writer(out);
        CHECK(Tools::FirewallConfig::ChangeFirewall(context, doc.Root(), &env, writer).IsOk());
        CHECK(writer.Finish().IsOk());

        Json::JsonDocument resDoc;
        CHECK(resDoc.Parse(out.View()).IsOk());
        Json::JsonValue warnings;
        CHECK(resDoc.Root().FindMember("warnings", warnings));
        CHECK(warnings.ItemCount() == 2);
    }

    // 3. Custom zone with masq=1 -> internet warning
    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString(
            "{\"operation\":\"rule_add\",\"name\":\"ext_web\",\"src\":\"ext\",\"proto\":\"tcp\",\"dest_port\":\"8080\",\"target\":\"ACCEPT\"}")).IsOk());
        Base::TextBuffer out(arena, OUTPUT_LIMIT);
        Json::JsonWriter writer(out);
        CHECK(Tools::FirewallConfig::ChangeFirewall(context, doc.Root(), &env, writer).IsOk());
        CHECK(writer.Finish().IsOk());

        Json::JsonDocument resDoc;
        CHECK(resDoc.Parse(out.View()).IsOk());
        Json::JsonValue warnings;
        CHECK(resDoc.Root().FindMember("warnings", warnings));
        CHECK(warnings.ItemCount() == 2);
    }

    // 4. src="*" -> internet warning
    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString(
            "{\"operation\":\"rule_add\",\"name\":\"star_all\",\"src\":\"*\",\"proto\":\"tcp\",\"target\":\"ACCEPT\"}")).IsOk());
        Base::TextBuffer out(arena, OUTPUT_LIMIT);
        Json::JsonWriter writer(out);
        CHECK(Tools::FirewallConfig::ChangeFirewall(context, doc.Root(), &env, writer).IsOk());
        CHECK(writer.Finish().IsOk());

        Json::JsonDocument resDoc;
        CHECK(resDoc.Parse(out.View()).IsOk());
        Json::JsonValue warnings;
        CHECK(resDoc.Root().FindMember("warnings", warnings));
        CHECK(warnings.ItemCount() == 2);
    }

    // 5. Invalid port range 90-80, icmp with port, unknown zone, modify zone section
    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString(
            "{\"operation\":\"rule_add\",\"name\":\"bad_range\",\"src\":\"lan\",\"proto\":\"tcp\",\"dest_port\":\"90-80\",\"target\":\"ACCEPT\"}")).IsOk());
        Base::TextBuffer out(arena, OUTPUT_LIMIT);
        Json::JsonWriter writer(out);
        CHECK(Tools::FirewallConfig::ChangeFirewall(context, doc.Root(), &env, writer).code == Base::StatusCode::INVALID_ARGUMENT);
    }
    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString(
            "{\"operation\":\"rule_add\",\"name\":\"bad_icmp\",\"src\":\"lan\",\"proto\":\"icmp\",\"dest_port\":\"80\",\"target\":\"ACCEPT\"}")).IsOk());
        Base::TextBuffer out(arena, OUTPUT_LIMIT);
        Json::JsonWriter writer(out);
        CHECK(Tools::FirewallConfig::ChangeFirewall(context, doc.Root(), &env, writer).code == Base::StatusCode::INVALID_ARGUMENT);
    }
    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString(
            "{\"operation\":\"rule_add\",\"name\":\"bad_zone\",\"src\":\"guest\",\"proto\":\"tcp\",\"target\":\"ACCEPT\"}")).IsOk());
        Base::TextBuffer out(arena, OUTPUT_LIMIT);
        Json::JsonWriter writer(out);
        CHECK(Tools::FirewallConfig::ChangeFirewall(context, doc.Root(), &env, writer).code == Base::StatusCode::INVALID_ARGUMENT);
    }
    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString(
            "{\"operation\":\"disable\",\"section\":\"zone_lan\"}")).IsOk());
        Base::TextBuffer out(arena, OUTPUT_LIMIT);
        Json::JsonWriter writer(out);
        CHECK(Tools::FirewallConfig::ChangeFirewall(context, doc.Root(), &env, writer).code == Base::StatusCode::INVALID_ARGUMENT);
    }

    // 6. redirect_add and remove
    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString(
            "{\"operation\":\"redirect_add\",\"name\":\"web_fwd\",\"src\":\"wan\",\"proto\":\"tcp\",\"src_dport\":\"80\",\"dest\":\"lan\",\"dest_ip\":\"192.168.1.10\",\"dest_port\":\"8080\"}")).IsOk());
        Base::TextBuffer out(arena, OUTPUT_LIMIT);
        Json::JsonWriter writer(out);
        CHECK(Tools::FirewallConfig::ChangeFirewall(context, doc.Root(), &env, writer).IsOk());
        CHECK(writer.Finish().IsOk());
    }
    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString(
            "{\"operation\":\"remove\",\"section\":\"allow_ping\"}")).IsOk());
        Base::TextBuffer out(arena, OUTPUT_LIMIT);
        Json::JsonWriter writer(out);
        CHECK(Tools::FirewallConfig::ChangeFirewall(context, doc.Root(), &env, writer).IsOk());
        CHECK(writer.Finish().IsOk());
    }

    RemoveTempEnv(root);
}

TEST_CASE(FirewallConfigExtraCases)
{
    char root[256];
    char cfg[320];
    char pend[320];
    char state[320];
    char snap[320];
    CHECK(CreateTempEnv(root, sizeof(root), cfg, sizeof(cfg), pend, sizeof(pend), state, sizeof(state), snap, sizeof(snap)));

    char fwFile[512];
    const int n = snprintf(fwFile, sizeof(fwFile), "%s/firewall", cfg);
    CHECK(n > 0 && static_cast<size_t>(n) < sizeof(fwFile));
    const char* extraFw =
        "config zone 'zone_wan'\n"
        "\toption name 'wan'\n"
        "\tlist network 'wan'\n"
        "\n"
        "config zone 'zone_mixed'\n"
        "\toption name 'mixed'\n"
        "\toption network 'lan wan6'\n"
        "\n"
        "config rule 'disabled_ssh'\n"
        "\toption name 'Disabled-SSH'\n"
        "\toption enabled '0'\n"
        "\toption src 'wan'\n"
        "\toption proto 'tcp'\n"
        "\toption dest_port '22 80'\n"
        "\toption target 'ACCEPT'\n";
    CHECK(WriteTextFile(fwFile, extraFw));

    Base::Arena arena(TEST_ARENA_CHUNK, TEST_ARENA_MAX);
    FakeGuard guard(state, arena);
    const Platform::UciDirectories dirs{cfg, pend};
    const Tools::ConfigChangeEnvironment env{&dirs, snap, FakeUbusCall, nullptr};
    Tools::ToolContext context{arena, Base::TextView::FromCString("test"), INT64_MAX, &guard};

    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString(
            "{\"operation\":\"rule_add\",\"name\":\"mixed_http\",\"src\":\"mixed\",\"proto\":\"tcp\",\"dest_port\":\"80\",\"target\":\"ACCEPT\"}")).IsOk());
        Base::TextBuffer out(arena, OUTPUT_LIMIT);
        Json::JsonWriter writer(out);
        CHECK(Tools::FirewallConfig::ChangeFirewall(context, doc.Root(), &env, writer).IsOk());
        CHECK(writer.Finish().IsOk());

        Json::JsonDocument resDoc;
        CHECK(resDoc.Parse(out.View()).IsOk());
        Json::JsonValue warnings;
        CHECK(resDoc.Root().FindMember("warnings", warnings));
        CHECK(warnings.ItemCount() == 2);
    }

    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString(
            "{\"operation\":\"enable\",\"section\":\"disabled_ssh\"}")).IsOk());
        Base::TextBuffer out(arena, OUTPUT_LIMIT);
        Json::JsonWriter writer(out);
        CHECK(Tools::FirewallConfig::ChangeFirewall(context, doc.Root(), &env, writer).IsOk());
        CHECK(writer.Finish().IsOk());

        Json::JsonDocument resDoc;
        CHECK(resDoc.Parse(out.View()).IsOk());
        Json::JsonValue warnings;
        CHECK(resDoc.Root().FindMember("warnings", warnings));
        CHECK(warnings.ItemCount() == 2);
    }

    {
        Json::JsonDocument doc;
        CHECK(doc.Parse(Base::TextView::FromCString(
            "{\"operation\":\"rule_add\",\"name\":\"wan_icmp\",\"src\":\"wan\",\"proto\":\"icmp\",\"target\":\"ACCEPT\"}")).IsOk());
        Base::TextBuffer out(arena, OUTPUT_LIMIT);
        Json::JsonWriter writer(out);
        CHECK(Tools::FirewallConfig::ChangeFirewall(context, doc.Root(), &env, writer).IsOk());
        CHECK(writer.Finish().IsOk());

        Json::JsonDocument resDoc;
        CHECK(resDoc.Parse(out.View()).IsOk());
        Json::JsonValue warnings;
        CHECK(resDoc.Root().FindMember("warnings", warnings));
        CHECK(warnings.ItemCount() == 1);
    }

    RemoveTempEnv(root);
}
