// 插件目录的单元测试：内置描述的数量与顺序、内容抽样、坏描述文件与重复 id。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Platform/PluginCatalog.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

using Base::Arena;
using Base::Array;
using Base::Status;
using Base::StatusCode;
using Base::TextView;
using Platform::LoadPluginCatalog;
using Platform::ParsePluginDocument;
using Platform::PluginDescriptor;

namespace {
// 测试用内存池的块大小与总量上限
const size_t ARENA_CHUNK_BYTES = 4096;
const size_t ARENA_MAX_BYTES = 4194304;

// 内置插件的数量
const size_t EXPECTED_PLUGIN_COUNT = 31;

// 允许的分类
const char* const ALLOWED_CATEGORIES[] = { "proxy", "dns", "adblock", "qos", "monitor", "multiwan", "vpn",
    "tunnel", "ddns", "container", "download", "share" };

// 按 id 查找插件，找不到返回 nullptr
const PluginDescriptor* FindPlugin(const Array<PluginDescriptor*>& plugins, const char* id)
{
    const TextView wanted = TextView::FromCString(id);
    for (size_t index = 0; index < plugins.Count(); ++index) {
        if (plugins.At(index)->id.Equals(wanted)) {
            return plugins.At(index);
        }
    }
    return nullptr;
}

// 文本是否属于允许的分类
bool IsAllowedCategory(TextView category)
{
    const size_t categoryCount = sizeof(ALLOWED_CATEGORIES) / sizeof(ALLOWED_CATEGORIES[0]);
    for (size_t index = 0; index < categoryCount; ++index) {
        if (category.Equals(TextView::FromCString(ALLOWED_CATEGORIES[index]))) {
            return true;
        }
    }
    return false;
}

// 解析一个坏描述文件，检查返回 INTERNAL
void CheckInvalidDocument(const char* documentText)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    Array<PluginDescriptor*> plugins(arena);
    const Status status = ParsePluginDocument(arena, TextView::FromCString(documentText), plugins);
    CHECK(status.code == StatusCode::INTERNAL);
    CHECK_TEXT("invalid plugin document", status.message);
    CHECK_UINT(0, plugins.Count());
}

// 写一份只有一个插件的描述文件，id 为 pluginId，port 文本为 portText
void BuildSinglePluginDocument(char* buffer, size_t bufferBytes, const char* pluginId, const char* portText)
{
    const int written = snprintf(buffer, bufferBytes,
        "{\"plugins\":[{\"id\":\"%s\",\"title\":\"T\",\"category\":\"proxy\",\"verified\":true,"
        "\"ports\":[{\"port\":%s,\"protocol\":\"tcp\",\"purpose\":\"p\"}]}]}",
        pluginId, portText);
    if (written < 0 || static_cast<size_t>(written) >= bufferBytes) {
        buffer[0] = '\0';
    }
}
}

TEST_CASE(PluginCatalogLoadsAllDocuments)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    Array<PluginDescriptor*> plugins(arena);
    const Status status = LoadPluginCatalog(arena, plugins);
    CHECK(status.IsOk());
    CHECK_UINT(EXPECTED_PLUGIN_COUNT, plugins.Count());

    // id 升序且不重复，分类都是允许的值
    for (size_t index = 0; index < plugins.Count(); ++index) {
        const PluginDescriptor* descriptor = plugins.At(index);
        CHECK(descriptor->id.length > 0);
        CHECK(descriptor->title.length > 0);
        CHECK(IsAllowedCategory(descriptor->category));
        if (index > 0) {
            const TextView previous = plugins.At(index - 1)->id;
            CHECK(!previous.Equals(descriptor->id));
            const TextView current = descriptor->id;
            const size_t commonLength = previous.length < current.length ? previous.length : current.length;
            const int order = commonLength == 0 ? 0 : memcmp(previous.data, current.data, commonLength);
            CHECK(order < 0 || (order == 0 && previous.length < current.length));
        }
    }

    // openclash 的端口与日志路径
    const PluginDescriptor* openclash = FindPlugin(plugins, "openclash");
    CHECK(openclash != nullptr);
    if (openclash != nullptr) {
        CHECK_UINT(7, openclash->ports.Count());
        CHECK_UINT(7890, openclash->ports.At(0).port);
        CHECK(openclash->ports.At(0).protocol.Equals(TextView::FromCString("both")));
        CHECK(openclash->ports.At(0).purpose.Equals(TextView::FromCString("HTTP proxy")));
        CHECK_UINT(7891, openclash->ports.At(1).port);
        CHECK_UINT(7892, openclash->ports.At(2).port);
        CHECK_UINT(7893, openclash->ports.At(3).port);
        CHECK_UINT(7895, openclash->ports.At(4).port);
        CHECK_UINT(7874, openclash->ports.At(5).port);
        CHECK_UINT(9090, openclash->ports.At(6).port);
        CHECK(openclash->ports.At(6).protocol.Equals(TextView::FromCString("tcp")));
        CHECK_UINT(2, openclash->logFiles.Count());
        CHECK(openclash->logFiles.At(0).Equals(TextView::FromCString("/tmp/openclash.log")));
        CHECK(openclash->logFiles.At(1).Equals(TextView::FromCString("/tmp/openclash_start.log")));
        CHECK(openclash->isVerified);
    }

    // ssr-plus 的服务是 shadowsocksr
    const PluginDescriptor* ssrPlus = FindPlugin(plugins, "ssr-plus");
    CHECK(ssrPlus != nullptr);
    if (ssrPlus != nullptr) {
        CHECK_UINT(1, ssrPlus->services.Count());
        CHECK(ssrPlus->services.At(0).Equals(TextView::FromCString("shadowsocksr")));
        CHECK(ssrPlus->isVerified);
    }

    // wireguard 没有服务
    const PluginDescriptor* wireguard = FindPlugin(plugins, "wireguard");
    CHECK(wireguard != nullptr);
    if (wireguard != nullptr) {
        CHECK_UINT(0, wireguard->services.Count());
        CHECK_UINT(1, wireguard->configs.Count());
        CHECK(wireguard->configs.At(0).Equals(TextView::FromCString("network")));
    }

    // 没有和源码核对过的插件标为 verified 为 false
    const PluginDescriptor* koolproxy = FindPlugin(plugins, "koolproxy");
    CHECK(koolproxy != nullptr);
    if (koolproxy != nullptr) {
        CHECK(!koolproxy->isVerified);
    }
    const PluginDescriptor* mwan3 = FindPlugin(plugins, "mwan3");
    CHECK(mwan3 != nullptr);
    if (mwan3 != nullptr) {
        CHECK(!mwan3->isVerified);
    }
    const PluginDescriptor* ddns = FindPlugin(plugins, "ddns");
    CHECK(ddns != nullptr);
    if (ddns != nullptr) {
        CHECK(!ddns->isVerified);
    }
}

TEST_CASE(PluginCatalogRejectsBadDocuments)
{
    // 坏 JSON
    CheckInvalidDocument("{\"plugins\":[");
    CheckInvalidDocument("not json");
    // 没有 plugins 数组
    CheckInvalidDocument("{\"items\":[]}");
    CheckInvalidDocument("{\"plugins\":{}}");
    // 缺少 id
    CheckInvalidDocument("{\"plugins\":[{\"title\":\"T\",\"category\":\"proxy\",\"verified\":true}]}");
    // 缺少 title
    CheckInvalidDocument("{\"plugins\":[{\"id\":\"a\",\"category\":\"proxy\",\"verified\":true}]}");
    // 缺少 category
    CheckInvalidDocument("{\"plugins\":[{\"id\":\"a\",\"title\":\"T\",\"verified\":true}]}");
    // 缺少 verified
    CheckInvalidDocument("{\"plugins\":[{\"id\":\"a\",\"title\":\"T\",\"category\":\"proxy\"}]}");
    // 端口范围与协议
    CheckInvalidDocument("{\"plugins\":[{\"id\":\"a\",\"title\":\"T\",\"category\":\"proxy\",\"verified\":true,"
                         "\"ports\":[{\"port\":0,\"protocol\":\"tcp\",\"purpose\":\"p\"}]}]}");
    CheckInvalidDocument("{\"plugins\":[{\"id\":\"a\",\"title\":\"T\",\"category\":\"proxy\",\"verified\":true,"
                         "\"ports\":[{\"port\":70000,\"protocol\":\"tcp\",\"purpose\":\"p\"}]}]}");
    CheckInvalidDocument("{\"plugins\":[{\"id\":\"a\",\"title\":\"T\",\"category\":\"proxy\",\"verified\":true,"
                         "\"ports\":[{\"port\":80,\"protocol\":\"icmp\",\"purpose\":\"p\"}]}]}");
}

TEST_CASE(PluginCatalogAcceptsSingleDocument)
{
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    Array<PluginDescriptor*> plugins(arena);
    const Status status = ParsePluginDocument(arena,
        TextView::FromCString("{\"plugins\":[{\"id\":\"demo\",\"title\":\"Demo\",\"category\":\"dns\","
                              "\"verified\":false,\"services\":[\"demo\"],\"unverified\":\"nothing\"}]}"),
        plugins);
    CHECK(status.IsOk());
    CHECK_UINT(1, plugins.Count());
    if (plugins.Count() == 1) {
        const PluginDescriptor& descriptor = *plugins.At(0);
        CHECK(descriptor.id.Equals(TextView::FromCString("demo")));
        CHECK(descriptor.title.Equals(TextView::FromCString("Demo")));
        CHECK(descriptor.category.Equals(TextView::FromCString("dns")));
        CHECK(!descriptor.isVerified);
        CHECK_UINT(1, descriptor.services.Count());
        CHECK(descriptor.services.At(0).Equals(TextView::FromCString("demo")));
        CHECK_UINT(0, descriptor.ports.Count());
    }

    // 端口为 1 与 65535 时可以解析
    char documentText[512];
    BuildSinglePluginDocument(documentText, sizeof(documentText), "low", "1");
    CHECK(ParsePluginDocument(arena, TextView::FromCString(documentText), plugins).IsOk());
    BuildSinglePluginDocument(documentText, sizeof(documentText), "high", "65535");
    CHECK(ParsePluginDocument(arena, TextView::FromCString(documentText), plugins).IsOk());
    CHECK_UINT(3, plugins.Count());
    if (plugins.Count() == 3) {
        CHECK_UINT(1, plugins.At(1)->ports.At(0).port);
        CHECK_UINT(65535, plugins.At(2)->ports.At(0).port);
    }
}
