// 隧道状态报告的单元测试：用固定的样例输出和构造的 UCI 结构，检查解析结果与密钥不外泄。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/TunnelReport.h"

#include <stddef.h>

using Base::Arena;
using Base::TextBuffer;
using Base::TextView;
using Json::JsonDocument;
using Json::JsonValue;
using Json::JsonWriter;
using Platform::TunnelBudget;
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

// 一次报告用到的内存、输出和写入器
struct Report {
    Arena arena;
    TextBuffer output;
    JsonWriter writer;
    TunnelBudget budget;
    JsonDocument document;

    Report()
        : arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES)
        , output(arena, OUTPUT_LIMIT)
        , writer(output)
        , budget{0, false}
    {
        writer.BeginObject();
    }

    // 结束对象并解析输出
    JsonValue Finish()
    {
        writer.EndObject();
        CHECK(writer.Finish().IsOk());
        CHECK(document.Parse(output.View()).IsOk());
        return document.Root();
    }

    bool Contains(const char* text) const
    {
        size_t position = 0;
        return output.View().Find(View(text), position);
    }
};

JsonValue Member(const JsonValue& object, const char* name)
{
    JsonValue value;
    CHECK(object.FindMember(name, value));
    return value;
}

JsonValue Item(const JsonValue& array, size_t index)
{
    JsonValue value;
    CHECK(array.ItemAt(index, value));
    return value;
}

bool TextIs(const JsonValue& object, const char* name, const char* expected)
{
    TextView text = View("");
    return Member(object, name).GetText(text) && text.Equals(View(expected));
}

int64_t Number(const JsonValue& object, const char* name)
{
    int64_t number = -1;
    CHECK(Member(object, name).GetInt64(number));
    return number;
}
}

TEST_CASE(TunnelReportWireguardDropsKeys)
{
    Report report;
    const char* dump =
        "wg0\tPRIVATEKEYSECRET=\tifacepublic=\t51820\toff\n"
        "wg0\tABCDEFGHIJKLMNOP=\tPRESHAREDSECRET=\t203.0.113.7:51820\t10.0.0.2/32\t1700000000\t1024\t2048\t25\n"
        "wg0\tQRSTUVWXYZ012345=\t(none)\t(none)\t10.0.0.3/32\t0\t0\t0\toff\n"
        "garbage line\n";
    Platform::WriteWireguardDump(report.arena, View(dump), report.writer, report.budget);
    const JsonValue root = report.Finish();
    CHECK(!report.Contains("PRIVATEKEY"));
    CHECK(!report.Contains("PRESHARED"));
    CHECK(!report.Contains("ABCDEFGHI"));
    CHECK_INT(1, Number(root, "interfaceCount"));
    const JsonValue interface = Item(Member(root, "interfaces"), 0);
    CHECK(TextIs(interface, "name", "wg0"));
    CHECK_INT(51820, Number(interface, "listenPort"));
    CHECK_INT(2, Number(interface, "peerCount"));
    const JsonValue peer = Item(Member(interface, "peers"), 0);
    CHECK(TextIs(peer, "publicKeyPrefix", "ABCDEFGH"));
    CHECK(TextIs(peer, "endpoint", "203.0.113.7:51820"));
    CHECK_INT(1700000000, Number(peer, "latestHandshake"));
    CHECK_INT(1024, Number(peer, "receivedBytes"));
    CHECK_INT(2048, Number(peer, "sentBytes"));
    JsonValue endpoint;
    CHECK(!Item(Member(interface, "peers"), 1).FindMember("endpoint", endpoint));
}

TEST_CASE(TunnelReportZerotierParsesJson)
{
    Report report;
    const char* info = "{\"address\":\"0123456789\",\"online\":true,\"version\":\"1.14.0\",\"secretIdentity\":\"HIDDENVALUE\"}";
    const char* networks = "[{\"nwid\":\"8056c2e21c000001\",\"name\":\"home\",\"status\":\"OK\",\"type\":\"PRIVATE\",\"portDeviceName\":\"zt0\",\"assignedAddresses\":[\"10.1.1.2/24\"]}]";
    Platform::WriteZerotierReport(report.arena, View(info), View(networks), report.writer, report.budget);
    const JsonValue root = report.Finish();
    CHECK(!report.Contains("HIDDENVALUE"));
    CHECK(TextIs(Member(root, "node"), "address", "0123456789"));
    CHECK_INT(1, Number(root, "networkCount"));
    const JsonValue network = Item(Member(root, "networks"), 0);
    CHECK(TextIs(network, "id", "8056c2e21c000001"));
    CHECK(TextIs(network, "device", "zt0"));
    CHECK_UINT(1, Member(network, "addresses").ItemCount());
}

TEST_CASE(TunnelReportZerotierBadInput)
{
    Report report;
    Platform::WriteZerotierReport(report.arena, View("zerotier-cli: missing port"), View("{}"), report.writer, report.budget);
    const JsonValue root = report.Finish();
    bool parsed = true;
    CHECK(Member(root, "nodeParsed").GetBool(parsed) && !parsed);
    parsed = true;
    CHECK(Member(root, "networksParsed").GetBool(parsed) && !parsed);
}

TEST_CASE(TunnelReportIpsecStatusAll)
{
    Report report;
    const char* text =
        "Security Associations (1 up, 0 connecting):\n"
        "    office[1]: ESTABLISHED 5 minutes ago, 192.0.2.1[user@example.com]...198.51.100.2[peer]\n"
        "    office[1]: IKEv2 SPIs: 0123_i* 4567_r, pre-shared key reauthentication in 2 hours\n"
        "    office[1]: IKE proposal: AES_CBC_256/HMAC_SHA2_256_128\n"
        "    office{1}:  INSTALLED, TUNNEL, reqid 1, ESP SPIs: c0000001_i c0000002_o\n"
        "    office{1}:  AES_CBC_256/HMAC_SHA2_256_128, 0 bytes_i, 0 bytes_o\n"
        "    office{1}:   10.0.0.0/24 === 10.1.0.0/24\n";
    Platform::WriteIpsecStatusAll(report.arena, View(text), report.writer, report.budget);
    const JsonValue root = report.Finish();
    CHECK(!report.Contains("example.com"));
    CHECK_INT(2, Number(root, "associationCount"));
    const JsonValue ike = Item(Member(root, "securityAssociations"), 0);
    CHECK(TextIs(ike, "name", "office"));
    CHECK(TextIs(ike, "state", "ESTABLISHED"));
    CHECK(TextIs(ike, "remoteAddress", "198.51.100.2"));
    const JsonValue child = Item(Member(root, "securityAssociations"), 1);
    CHECK(TextIs(child, "kind", "child"));
    CHECK(TextIs(child, "state", "INSTALLED"));
}

TEST_CASE(TunnelReportSwanctlList)
{
    Report report;
    const char* text =
        "office: #3, ESTABLISHED, IKEv2, 0123_i* 4567_r\n"
        "  local  'me@example.com' @ 192.0.2.1[4500]\n"
        "  remote 'peer@example.com' @ 198.51.100.2[4500]\n"
        "  AES_CBC-256/HMAC_SHA2_256_128/PRF_HMAC_SHA2_256/MODP_2048\n"
        "  net: #7, reqid 1, INSTALLED, TUNNEL, ESP:AES_GCM_16-256\n"
        "    local  10.0.0.0/24\n"
        "    remote 10.1.0.0/24\n";
    Platform::WriteSwanctlSas(report.arena, View(text), report.writer, report.budget);
    const JsonValue root = report.Finish();
    CHECK(!report.Contains("example.com"));
    CHECK_INT(2, Number(root, "associationCount"));
    const JsonValue ike = Item(Member(root, "securityAssociations"), 0);
    CHECK(TextIs(ike, "remoteAddress", "198.51.100.2"));
    CHECK(TextIs(ike, "id", "3"));
    const JsonValue child = Item(Member(root, "securityAssociations"), 1);
    CHECK(TextIs(child, "name", "net"));
    CHECK(TextIs(child, "state", "INSTALLED"));
}

TEST_CASE(TunnelReportOpenvpnInstances)
{
    Report report;
    const TextView enabled = View("1");
    const TextView port = View("1194");
    const TextView client = View("1");
    const UciOption options[] = {
        {View("enabled"), &enabled, 1, false},
        {View("port"), &port, 1, false},
        {View("client"), &client, 1, false},
    };
    const UciSection sections[] = {{View("home"), View("openvpn"), false, options, 3}};
    const UciPackage package = {View("openvpn"), sections, 1};
    Platform::WriteOpenvpnInstances(report.arena, package, report.writer, report.budget);
    const JsonValue root = report.Finish();
    const JsonValue instance = Item(Member(root, "instances"), 0);
    CHECK(TextIs(instance, "name", "home"));
    CHECK(TextIs(instance, "role", "client"));
    CHECK_INT(1194, Number(instance, "port"));
}

TEST_CASE(TunnelReportFrpcSkipsCommonAndSecrets)
{
    Report report;
    const TextView token = View("TOKENSECRET");
    const TextView sharedKey = View("STCPSECRET");
    const TextView localPort = View("22");
    const TextView remotePort = View("6000");
    const UciOption commonOptions[] = {{View("token"), &token, 1, false}};
    const UciOption proxyOptions[] = {
        {View("local_port"), &localPort, 1, false},
        {View("remote_port"), &remotePort, 1, false},
        {View("sk"), &sharedKey, 1, false},
    };
    const UciSection sections[] = {
        {View("common"), View("conf"), false, commonOptions, 1},
        {View("ssh"), View("conf"), false, proxyOptions, 3},
    };
    const UciPackage package = {View("frpc"), sections, 2};
    Platform::WriteFrpcProxies(report.arena, package, report.writer, report.budget);
    const JsonValue root = report.Finish();
    CHECK(!report.Contains("SECRET"));
    CHECK_INT(1, Number(root, "proxyCount"));
    const JsonValue proxy = Item(Member(root, "proxies"), 0);
    CHECK(TextIs(proxy, "name", "ssh"));
    CHECK(TextIs(proxy, "type", "tcp"));
    CHECK_INT(22, Number(proxy, "localPort"));
    CHECK_INT(6000, Number(proxy, "remotePort"));
}

TEST_CASE(TunnelReportFrpsBindPort)
{
    Report report;
    const TextView bindPort = View("7000");
    const UciOption options[] = {{View("bind_port"), &bindPort, 1, false}};
    const UciSection sections[] = {{View("common"), View("conf"), false, options, 1}};
    const UciPackage package = {View("frps"), sections, 1};
    Platform::WriteFrpsPorts(package, report.writer);
    const JsonValue root = report.Finish();
    CHECK_INT(7000, Number(Member(root, "server"), "bindPort"));
}
