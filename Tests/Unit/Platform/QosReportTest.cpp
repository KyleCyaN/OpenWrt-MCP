// QoS 信息的单元测试：tc 输出的两种解析，以及 QoS 配置的报告。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/QosReport.h"

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

using Base::Arena;
using Base::Array;
using Base::StatusCode;
using Base::TextBuffer;
using Base::TextView;
using Json::JsonDocument;
using Json::JsonValue;
using Json::JsonWriter;
using Platform::QdiscInfo;

namespace {
const size_t CHUNK_BYTES = 4096;
const size_t ARENA_LIMIT = 1048576;
const size_t OUTPUT_LIMIT = 262144;
const size_t PATH_BYTES = 256;

TextView View(const char* text)
{
    return TextView::FromCString(text);
}

// 在目录里写一个配置文件
void WriteConfig(const char* directory, const char* name, const char* content)
{
    char path[PATH_BYTES];
    const int written = snprintf(path, sizeof(path), "%s/%s", directory, name);
    if (written < 0 || static_cast<size_t>(written) >= sizeof(path)) {
        CHECK(false);
        return;
    }
    FILE* file = fopen(path, "wb");
    CHECK(file != nullptr);
    if (file == nullptr) {
        return;
    }
    CHECK(fputs(content, file) >= 0);
    CHECK(fclose(file) == 0);
}

void RemoveConfig(const char* directory, const char* name)
{
    char path[PATH_BYTES];
    const int written = snprintf(path, sizeof(path), "%s/%s", directory, name);
    if (written >= 0 && static_cast<size_t>(written) < sizeof(path)) {
        CHECK(unlink(path) == 0);
    }
}
}

TEST_CASE(QosReportParsesJson)
{
    Arena arena(CHUNK_BYTES, ARENA_LIMIT);
    Array<QdiscInfo> qdiscs(arena);
    CHECK(Platform::ParseQdiscJson(arena, View(
        "[{\"kind\":\"cake\",\"handle\":\"8001:\",\"dev\":\"eth1\",\"root\":true,"
        "\"options\":{\"bandwidth\":2500000},\"bytes\":12,\"packets\":3,\"drops\":1,\"overlimits\":2,\"requeues\":4},"
        "{\"kind\":\"cake\",\"handle\":\"8002:\",\"dev\":\"ifb4eth1\",\"parent\":\"1:1\",\"options\":{\"bandwidth\":\"unlimited\"}}]\n"),
        qdiscs).IsOk());
    CHECK_UINT(2, qdiscs.Count());
    if (qdiscs.Count() != 2) {
        return;
    }
    CHECK(qdiscs.At(0).device.Equals(View("eth1")));
    CHECK(qdiscs.At(0).isRoot);
    CHECK(qdiscs.At(0).hasStats);
    CHECK_UINT(12, qdiscs.At(0).bytes);
    CHECK_UINT(1, qdiscs.At(0).drops);
    CHECK_UINT(4, qdiscs.At(0).requeues);
    CHECK(qdiscs.At(0).hasBandwidthBytes);
    CHECK_UINT(2500000, qdiscs.At(0).bandwidthBytesPerSecond);
    CHECK(qdiscs.At(1).parent.Equals(View("1:1")));
    CHECK(!qdiscs.At(1).hasStats);
    CHECK(!qdiscs.At(1).hasBandwidthBytes);
    CHECK(qdiscs.At(1).bandwidthText.Equals(View("unlimited")));
}

TEST_CASE(QosReportRejectsNonJson)
{
    Arena arena(CHUNK_BYTES, ARENA_LIMIT);
    Array<QdiscInfo> qdiscs(arena);
    CHECK(Platform::ParseQdiscJson(arena, View("qdisc noqueue 0: dev lo root"), qdiscs).code == StatusCode::INVALID_ARGUMENT);
    CHECK(Platform::ParseQdiscJson(arena, View("{}"), qdiscs).code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(QosReportParsesText)
{
    Arena arena(CHUNK_BYTES, ARENA_LIMIT);
    Array<QdiscInfo> qdiscs(arena);
    CHECK(Platform::ParseQdiscText(arena, View(
        "qdisc noqueue 0: dev lo root refcnt 2 \n"
        " Sent 0 bytes 0 pkt (dropped 0, overlimits 0 requeues 0) \n"
        " backlog 0b 0p requeues 0\n"
        "qdisc cake 8001: dev eth1 root refcnt 2 bandwidth 20Mbit diffserv3\n"
        " Sent 1500 bytes 2 pkt (dropped 3, overlimits 4 requeues 5) \n"
        "qdisc ingress ffff: dev eth1 parent ffff:fff1 ----------------\n"),
        qdiscs).IsOk());
    CHECK_UINT(3, qdiscs.Count());
    if (qdiscs.Count() != 3) {
        return;
    }
    CHECK(qdiscs.At(0).kind.Equals(View("noqueue")));
    CHECK(qdiscs.At(0).hasStats);
    CHECK(qdiscs.At(1).bandwidthText.Equals(View("20Mbit")));
    CHECK_UINT(1500, qdiscs.At(1).bytes);
    CHECK_UINT(2, qdiscs.At(1).packets);
    CHECK_UINT(3, qdiscs.At(1).drops);
    CHECK_UINT(4, qdiscs.At(1).overlimits);
    CHECK_UINT(5, qdiscs.At(1).requeues);
    CHECK(qdiscs.At(2).parent.Equals(View("ffff:fff1")));
    CHECK(!qdiscs.At(2).isRoot);
    CHECK(!qdiscs.At(2).hasStats);
}

TEST_CASE(QosReportTextWithoutQdisc)
{
    Arena arena(CHUNK_BYTES, ARENA_LIMIT);
    Array<QdiscInfo> qdiscs(arena);
    CHECK(Platform::ParseQdiscText(arena, View(""), qdiscs).IsOk());
    CHECK(Platform::ParseQdiscText(arena, View("Usage: tc ...\n"), qdiscs).code == StatusCode::INVALID_ARGUMENT);
    CHECK_UINT(0, qdiscs.Count());
}

TEST_CASE(QosReportWritesConfigs)
{
    char directory[] = "/tmp/openwrt-mcp-qos-XXXXXX";
    CHECK(mkdtemp(directory) != nullptr);
    WriteConfig(directory, "sqm",
        "config queue 'eth1'\n\toption enabled '1'\n\toption interface 'eth1'\n\toption download '85000'\n"
        "\toption secret_option 'hidden'\n");
    WriteConfig(directory, "eqos",
        "config eqos\n\toption enabled 0\n\toption download 100\n\nconfig device\n\toption ip '192.168.1.100'\n");

    Arena arena(CHUNK_BYTES, ARENA_LIMIT);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonWriter writer(output);
    const Platform::UciDirectories directories = {directory, "/tmp/openwrt-mcp-qos-no-pending"};
    size_t textBytes = 0;
    bool truncated = false;
    writer.BeginObject();
    Platform::WriteQosConfigs(arena, directories, writer, textBytes, truncated);
    writer.EndObject();
    CHECK(writer.Finish().IsOk());
    CHECK(!truncated);
    CHECK(textBytes > 0);

    JsonDocument document;
    CHECK(document.Parse(output.View()).IsOk());
    JsonValue configs;
    CHECK(document.Root().FindMember("configs", configs));
    CHECK_UINT(2, configs.ItemCount());
    JsonValue sqm;
    CHECK(configs.ItemAt(0, sqm));
    JsonValue enabled;
    bool isEnabled = false;
    CHECK(sqm.FindMember("enabled", enabled) && enabled.GetBool(isEnabled));
    CHECK(isEnabled);
    JsonValue eqos;
    CHECK(configs.ItemAt(1, eqos));
    CHECK(eqos.FindMember("enabled", enabled) && enabled.GetBool(isEnabled));
    CHECK(!isEnabled);
    size_t position = 0;
    CHECK(output.View().Find(View("85000"), position));
    CHECK(!output.View().Find(View("hidden"), position));

    RemoveConfig(directory, "sqm");
    RemoveConfig(directory, "eqos");
    CHECK(rmdir(directory) == 0);
}
