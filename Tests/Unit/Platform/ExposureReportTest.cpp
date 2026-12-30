// 外网暴露推断的单元测试：用构造的防火墙配置、已加载规则和监听端口检查判断结果。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/ExposureReport.h"

#include <stddef.h>

using Base::Arena;
using Base::TextBuffer;
using Base::TextView;
using Json::JsonDocument;
using Json::JsonValue;
using Json::JsonWriter;
using Platform::ExposureInputs;
using Platform::ExposureSocket;
using Platform::FirewallRuleset;
using Platform::UciOption;
using Platform::UciPackage;
using Platform::UciSection;

namespace {
const size_t ARENA_CHUNK_BYTES = 4096;
const size_t ARENA_MAX_BYTES = 1048576;
const size_t OUTPUT_LIMIT = 65536;

TextView View(const char* text)
{
    return TextView::FromCString(text);
}

// 一份固定的防火墙配置：wan 默认拒绝，放行 tcp 22 和 tcp 443（带来源条件），并转发 8080
const TextView WAN = View("wan");
const TextView REJECT_TEXT = View("REJECT");
const TextView ACCEPT_TEXT = View("ACCEPT");
const TextView TCP_TEXT = View("tcp");
const TextView PORT_22 = View("22");
const TextView PORT_443 = View("443");
const TextView PORT_8080 = View("8080");
const TextView SOURCE_IP = View("198.51.100.1");
const TextView LAN_HOST = View("192.168.1.10");

const UciOption ZONE_OPTIONS[] = {{View("name"), &WAN, 1, false}, {View("input"), &REJECT_TEXT, 1, false}};
const UciOption SSH_OPTIONS[] = {
    {View("src"), &WAN, 1, false}, {View("proto"), &TCP_TEXT, 1, false},
    {View("dest_port"), &PORT_22, 1, false}, {View("target"), &ACCEPT_TEXT, 1, false},
};
const UciOption LIMITED_OPTIONS[] = {
    {View("src"), &WAN, 1, false}, {View("proto"), &TCP_TEXT, 1, false},
    {View("dest_port"), &PORT_443, 1, false}, {View("src_ip"), &SOURCE_IP, 1, false},
    {View("target"), &ACCEPT_TEXT, 1, false},
};
const UciOption FORWARD_OPTIONS[] = {
    {View("src"), &WAN, 1, false}, {View("proto"), &TCP_TEXT, 1, false},
    {View("src_dport"), &PORT_8080, 1, false}, {View("dest_ip"), &LAN_HOST, 1, false},
};
const UciSection SECTIONS[] = {
    {View("z"), View("zone"), true, ZONE_OPTIONS, 2},
    {View("r1"), View("rule"), true, SSH_OPTIONS, 4},
    {View("r2"), View("rule"), true, LIMITED_OPTIONS, 5},
    {View("d1"), View("redirect"), true, FORWARD_OPTIONS, 4},
};
const UciPackage FIREWALL = {View("firewall"), SECTIONS, 4};

struct Report {
    Arena arena;
    TextBuffer output;
    JsonDocument document;

    Report()
        : arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES)
        , output(arena, OUTPUT_LIMIT)
    {
    }

    JsonValue Run(const ExposureInputs& inputs)
    {
        JsonWriter writer(output);
        writer.BeginObject();
        Platform::WriteExposureReport(arena, inputs, writer);
        writer.EndObject();
        CHECK(writer.Finish().IsOk());
        CHECK(document.Parse(output.View()).IsOk());
        return document.Root();
    }
};

// 解析一段 nft 规则，使 input_wan 链存在
void LoadRules(Arena& arena, FirewallRuleset& ruleset, const char* extraRule)
{
    CHECK(Platform::ParseNftRuleset(arena, View(extraRule), ruleset).IsOk());
}

const char* const BASE_RULES =
    "table inet fw4 {\n"
    "\tchain input_wan {\n"
    "\t\tjump reject_from_wan\n"
    "\t}\n"
    "}\n";

const char* const PORT_80_RULES =
    "table inet fw4 {\n"
    "\tchain input_wan {\n"
    "\t\ttcp dport { 80, 8000-8001 } counter packets 0 bytes 0 accept\n"
    "\t}\n"
    "}\n";

// 取第 index 条记录的 exposure 文本是否为 expected
bool ExposureIs(const JsonValue& root, size_t index, const char* expected)
{
    JsonValue entries;
    JsonValue entry;
    JsonValue exposure;
    TextView text = View("");
    return root.FindMember("entries", entries) && entries.ItemAt(index, entry) && entry.FindMember("exposure", exposure)
        && exposure.GetText(text) && text.Equals(View(expected));
}

ExposureInputs Inputs(const ExposureSocket* sockets, size_t count, const UciPackage* firewall, const FirewallRuleset* ruleset)
{
    return {sockets, count, true, firewall, ruleset};
}
}

TEST_CASE(ExposureReportRulesAndForward)
{
    Report report;
    FirewallRuleset ruleset(report.arena);
    LoadRules(report.arena, ruleset, BASE_RULES);
    const ExposureSocket sockets[] = {
        {"tcp", View("0.0.0.0"), 22},
        {"tcp", View("0.0.0.0"), 443},
        {"tcp", View("0.0.0.0"), 53},
        {"tcp", View("127.0.0.1"), 22},
        {"tcp", View("192.168.1.1"), 22},
    };
    const JsonValue root = report.Run(Inputs(sockets, 5, &FIREWALL, &ruleset));
    // 第 0 条是端口转发
    CHECK(ExposureIs(root, 0, "likely"));
    CHECK(ExposureIs(root, 1, "likely"));
    CHECK(ExposureIs(root, 2, "unknown"));
    CHECK(ExposureIs(root, 3, "unlikely"));
    CHECK(ExposureIs(root, 4, "unlikely"));
    CHECK(ExposureIs(root, 5, "unknown"));
}

TEST_CASE(ExposureReportLoadedRuleAccepts)
{
    Report report;
    FirewallRuleset ruleset(report.arena);
    LoadRules(report.arena, ruleset, PORT_80_RULES);
    const ExposureSocket sockets[] = {{"tcp", View("::"), 80}, {"tcp", View("0.0.0.0"), 8001}, {"udp", View("0.0.0.0"), 80}};
    const JsonValue root = report.Run(Inputs(sockets, 3, &FIREWALL, &ruleset));
    CHECK(ExposureIs(root, 1, "likely"));
    CHECK(ExposureIs(root, 2, "likely"));
    CHECK(ExposureIs(root, 3, "unlikely"));
}

TEST_CASE(ExposureReportMissingDataIsUnknown)
{
    Report report;
    const ExposureSocket sockets[] = {{"tcp", View("0.0.0.0"), 80}};
    const JsonValue root = report.Run(Inputs(sockets, 1, nullptr, nullptr));
    CHECK(ExposureIs(root, 0, "unknown"));
    JsonValue limitation;
    CHECK(root.FindMember("limitation", limitation));

    Report second;
    const JsonValue secondRoot = second.Run(Inputs(sockets, 1, &FIREWALL, nullptr));
    CHECK(ExposureIs(secondRoot, 1, "unknown"));
}
