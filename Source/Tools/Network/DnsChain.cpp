// dns_chain 工具：追踪域名解析链路，逐跳查询本地与上游 DNS 服务器。
// SPDX-License-Identifier: GPL-3.0-only

#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/DnsClient.h"
#include "Platform/DnsUpstreams.h"
#include "Platform/PluginState.h"
#include "Platform/UciStore.h"
#include "Policy/PathGuard.h"
#include "Policy/Redactor.h"
#include "System/Clock.h"
#include "System/ProcFs.h"
#include "Tools/ToolSupport.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

namespace Tools::DnsChain {

Base::Status TraceDnsChain(
    ToolContext& context,
    const Json::JsonValue& arguments,
    const Platform::UciDirectories& directories,
    const char* procRoot,
    Json::JsonWriter& result);

namespace {

// 内存池块大小与上限
const size_t WORK_CHUNK_BYTES = 65536;
const size_t WORK_MAX_BYTES = 8388608;

// 跳数与时间限制
const size_t MAX_HOPS = 12;
const int64_t HOP_TIMEOUT_MS = 3000;
const int64_t RESERVE_DEADLINE_MS = 2000;

// resolvfile 最大读取字节数与参数长度上限
const size_t RESOLV_MAX_BYTES = 65536;
const size_t MAX_NAME_BYTES = 256;
const size_t MAX_SERVER_BYTES = 128;
const size_t ADDRESS_BUFFER_BYTES = 128;

// 默认值
const char* const DEFAULT_SERVER = "127.0.0.1";
const int64_t DEFAULT_PORT = 53;
const char* const DEFAULT_RESOLV_FILE = "/tmp/resolv.conf.d/resolv.conf.auto";

// 固定选项
const char* const TYPE_CHOICES[] = {"A", "AAAA"};
const char* const ALLOWED_ARGUMENTS[] = {"name", "server", "port", "type"};

// 工具元信息文本
const char* const TOOL_NAME = "dns_chain";
const char* const TOOL_TITLE = "Trace the DNS chain";
const char* const TOOL_DESCRIPTION = "Trace the DNS resolution chain hop by hop from a starting server.";
const char* const TOOL_SCHEMA =
    "{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"name\"],"
    "\"properties\":{"
    "\"name\":{\"type\":\"string\",\"description\":\"Domain name to trace\"},"
    "\"server\":{\"type\":\"string\",\"description\":\"Starting DNS server IP address\",\"default\":\"127.0.0.1\"},"
    "\"port\":{\"type\":\"integer\",\"description\":\"Starting DNS server port\",\"minimum\":1,\"maximum\":65535,\"default\":53},"
    "\"type\":{\"type\":\"string\",\"description\":\"DNS record type to query\",\"enum\":[\"A\",\"AAAA\"],\"default\":\"A\"}"
    "}}";

// 待查队列项
struct HopTarget {
    Base::TextView address;
    uint16_t port;
};

// 记录已访问节点
struct VisitedTarget {
    bool isLocal;
    Base::TextView address;
    uint16_t port;
};

// 写入前脱敏设备文本，失败时写 "***"
Base::TextView SafeRedact(Base::Arena& arena, Base::TextView text)
{
    Base::TextView redacted = Base::TextView::FromCString("");
    if (!Policy::RedactText(arena, text, redacted).IsOk()) {
        return Base::TextView::FromCString(Policy::REDACTED_TEXT);
    }
    return redacted;
}

// 检查是否为合法 IPv4 或 IPv6 地址（允许 %接口名）
bool IsValidServerIp(Base::TextView address)
{
    if (address.length == 0 || address.length >= ADDRESS_BUFFER_BYTES) {
        return false;
    }
    char buffer[ADDRESS_BUFFER_BYTES];
    size_t copyLength = address.length;
    bool hasZone = false;
    size_t percentIndex = 0;
    if (address.Find(Base::TextView::FromCString("%"), percentIndex)) {
        if (percentIndex == 0 || percentIndex + 1 >= address.length) {
            return false;
        }
        hasZone = true;
        copyLength = percentIndex;
    }
    memcpy(buffer, address.data, copyLength);
    buffer[copyLength] = '\0';

    if (!hasZone) {
        struct in_addr ipv4 {};
        if (inet_pton(AF_INET, buffer, &ipv4) == 1) {
            return true;
        }
    }
    struct in6_addr ipv6 {};
    return inet_pton(AF_INET6, buffer, &ipv6) == 1;
}

// 判断目标是否已在已访问列表中（所有本机地址视为同一地址）
bool IsVisited(const Base::Array<VisitedTarget>& visited, Base::TextView address, uint16_t port)
{
    const bool local = Platform::IsLocalDnsAddress(address);
    for (size_t index = 0; index < visited.Count(); ++index) {
        const VisitedTarget& item = visited.At(index);
        if (item.port != port) {
            continue;
        }
        if (local && item.isLocal) {
            return true;
        }
        if (!local && !item.isLocal && item.address.EqualsIgnoreCase(address)) {
            return true;
        }
    }
    return false;
}

// 把 RCODE 转成名称
const char* ResponseCodeName(int responseCode)
{
    switch (responseCode) {
    case 0:
        return "NOERROR";
    case 1:
        return "FORMERR";
    case 2:
        return "SERVFAIL";
    case 3:
        return "NXDOMAIN";
    case 4:
        return "NOTIMP";
    case 5:
        return "REFUSED";
    default:
        return "OTHER";
    }
}

// 把记录类型转成文本
const char* RecordTypeName(Platform::DnsRecordType type)
{
    switch (type) {
    case Platform::DnsRecordType::A:
        return "A";
    case Platform::DnsRecordType::CNAME:
        return "CNAME";
    case Platform::DnsRecordType::AAAA:
        return "AAAA";
    default:
        return "OTHER";
    }
}

// 在端口监听列表里查找指定端口的 UDP 进程
void FindUdpOwner(const Base::Array<Platform::PortOwner>& owners, uint16_t port, Base::TextView& program, int& processId)
{
    program = Base::TextView::FromCString("");
    processId = 0;
    const Base::TextView udp = Base::TextView::FromCString("udp");
    const Base::TextView udp6 = Base::TextView::FromCString("udp6");
    for (size_t index = 0; index < owners.Count(); ++index) {
        const Platform::PortOwner& owner = owners.At(index);
        if (owner.socket.port != port) {
            continue;
        }
        const Base::TextView protocol = Base::TextView::FromCString(owner.socket.protocol);
        if (protocol.Equals(udp) || protocol.Equals(udp6)) {
            program = owner.processName;
            processId = owner.processId;
            return;
        }
    }
}

// 用 PathGuard 安全读取 resolv.conf，最多 65536 字节
bool ReadGuardedResolvFile(Base::Arena& arena, Base::TextView path, Base::TextView& content)
{
    if (path.length == 0 || path.data[0] != '/') {
        return false;
    }
    int descriptor = -1;
    Base::TextView realPath = Base::TextView::FromCString("");
    if (!Policy::OpenGuardedFile(arena, path, descriptor, realPath).IsOk()) {
        return false;
    }

    char* buffer = static_cast<char*>(arena.Allocate(RESOLV_MAX_BYTES, 1));
    if (buffer == nullptr) {
        close(descriptor);
        return false;
    }

    size_t totalRead = 0;
    while (totalRead < RESOLV_MAX_BYTES) {
        const ssize_t bytesRead = read(descriptor, buffer + totalRead, RESOLV_MAX_BYTES - totalRead);
        if (bytesRead < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(descriptor);
            return false;
        }
        if (bytesRead == 0) {
            break;
        }
        totalRead += static_cast<size_t>(bytesRead);
    }
    close(descriptor);
    content = {buffer, totalRead};
    return true;
}

// 从 dnsmasq UCI 配置读取上游
void CollectDnsmasqUpstreams(
    Base::Arena& arena,
    const Platform::UciDirectories& directories,
    uint16_t port,
    Base::TextView domainName,
    Base::Array<Platform::DnsUpstream>& upstreams)
{
    Platform::UciPackage dhcpPackage {};
    if (!Platform::ReadUciPackage(arena, directories, Base::TextView::FromCString("dhcp"), true, dhcpPackage).IsOk()) {
        return;
    }

    const Base::TextView dnsmasqType = Base::TextView::FromCString("dnsmasq");
    const Platform::UciSection* matchedSection = nullptr;
    for (size_t index = 0; index < dhcpPackage.sectionCount; ++index) {
        const Platform::UciSection& section = dhcpPackage.sections[index];
        if (!section.type.Equals(dnsmasqType)) {
            continue;
        }
        uint64_t sectionPort = 53;
        const Base::TextView portText = Platform::FindUciValue(section, "port");
        if (portText.length > 0) {
            if (!portText.ParseUint64(sectionPort)) {
                continue;
            }
        }
        if (sectionPort == static_cast<uint64_t>(port)) {
            matchedSection = &section;
            break;
        }
    }

    if (matchedSection == nullptr) {
        return;
    }

    const Base::TextView serverOptionName = Base::TextView::FromCString("server");
    for (size_t index = 0; index < matchedSection->optionCount; ++index) {
        const Platform::UciOption& option = matchedSection->options[index];
        if (option.name.Equals(serverOptionName) && option.valueCount > 0) {
            (void)Platform::SelectDnsmasqServers(arena, option.values, option.valueCount, domainName, upstreams);
            break;
        }
    }

    if (upstreams.Count() == 0) {
        const Base::TextView noResolv = Platform::FindUciValue(*matchedSection, "noresolv");
        if (!noResolv.Equals(Base::TextView::FromCString("1"))) {
            Base::TextView resolvPath = Platform::FindUciValue(*matchedSection, "resolvfile");
            if (resolvPath.length == 0) {
                resolvPath = Base::TextView::FromCString(DEFAULT_RESOLV_FILE);
            }
            Base::TextView resolvText = Base::TextView::FromCString("");
            if (ReadGuardedResolvFile(arena, resolvPath, resolvText)) {
                (void)Platform::ParseResolvConf(arena, resolvText, upstreams);
            }
        }
    }
}

// 从 smartdns UCI 配置读取上游
void CollectSmartdnsUpstreams(
    Base::Arena& arena,
    const Platform::UciDirectories& directories,
    Base::Array<Platform::DnsUpstream>& upstreams)
{
    Platform::UciPackage smartdnsPackage {};
    if (!Platform::ReadUciPackage(arena, directories, Base::TextView::FromCString("smartdns"), true, smartdnsPackage).IsOk()) {
        return;
    }

    const Base::TextView serverType = Base::TextView::FromCString("server");
    for (size_t index = 0; index < smartdnsPackage.sectionCount; ++index) {
        const Platform::UciSection& section = smartdnsPackage.sections[index];
        if (!section.type.Equals(serverType)) {
            continue;
        }
        const Base::TextView enabled = Platform::FindUciValue(section, "enabled");
        if (enabled.Equals(Base::TextView::FromCString("0"))) {
            continue;
        }
        const Base::TextView ipText = Platform::FindUciValue(section, "ip");
        if (ipText.length == 0) {
            continue;
        }
        Platform::DnsUpstream upstream {};
        if (!Platform::ParseSmartdnsServer(ipText, upstream)) {
            continue;
        }
        const Base::TextView portText = Platform::FindUciValue(section, "port");
        if (portText.length > 0) {
            uint64_t parsedPort = 0;
            if (portText.ParseUint64(parsedPort) && parsedPort >= 1 && parsedPort <= 65535) {
                upstream.port = static_cast<uint16_t>(parsedPort);
            }
        }
        const Base::TextView typeText = Platform::FindUciValue(section, "type");
        if (typeText.EqualsIgnoreCase(Base::TextView::FromCString("https")) ||
            typeText.EqualsIgnoreCase(Base::TextView::FromCString("tls")) ||
            typeText.EqualsIgnoreCase(Base::TextView::FromCString("quic"))) {
            upstream.kind = "encrypted";
        }
        if (!upstreams.Push(upstream).IsOk()) {
            return;
        }
    }
}

// 工具入口：使用系统默认 UCI 目录与 /proc
Base::Status HandleDnsChain(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    return TraceDnsChain(context, arguments, Platform::SYSTEM_UCI_DIRECTORIES, System::PROC_ROOT, result);
}

}

Base::Status TraceDnsChain(
    ToolContext& context,
    const Json::JsonValue& arguments,
    const Platform::UciDirectories& directories,
    const char* procRoot,
    Json::JsonWriter& result)
{
    ToolArguments reader(context.arena, arguments);
    const Base::Status allowStatus = reader.AllowOnly(ALLOWED_ARGUMENTS, sizeof(ALLOWED_ARGUMENTS) / sizeof(ALLOWED_ARGUMENTS[0]));
    if (!allowStatus.IsOk()) {
        return allowStatus;
    }

    Base::TextView domainName = Base::TextView::FromCString("");
    const Base::Status nameStatus = reader.ReadText("name", MAX_NAME_BYTES, domainName);
    if (!nameStatus.IsOk()) {
        return nameStatus;
    }
    if (domainName.length == 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "name: required");
    }
    if (!Platform::IsValidDomainName(domainName)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "name: invalid domain name");
    }

    Base::TextView startServer = Base::TextView::FromCString(DEFAULT_SERVER);
    const Base::Status serverStatus = reader.ReadText("server", MAX_SERVER_BYTES, startServer);
    if (!serverStatus.IsOk()) {
        return serverStatus;
    }
    if (!IsValidServerIp(startServer)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "server: invalid address");
    }

    int64_t startPort = DEFAULT_PORT;
    const Base::Status portStatus = reader.ReadInt64("port", 1, 65535, startPort);
    if (!portStatus.IsOk()) {
        return portStatus;
    }

    size_t typeIndex = 0;
    const Base::Status typeStatus = reader.ReadChoice("type", TYPE_CHOICES, sizeof(TYPE_CHOICES) / sizeof(TYPE_CHOICES[0]), typeIndex);
    if (!typeStatus.IsOk()) {
        return typeStatus;
    }
    const Platform::DnsRecordType recordType = typeIndex == 1 ? Platform::DnsRecordType::AAAA : Platform::DnsRecordType::A;
    const char* const recordTypeName = TYPE_CHOICES[typeIndex];

    Base::Arena workArena(WORK_CHUNK_BYTES, WORK_MAX_BYTES);
    Base::Array<Platform::PortOwner> portOwners(workArena);
    (void)Platform::LoadPortOwners(workArena, procRoot, portOwners); // 失败时继续，程序名为空

    Base::Array<HopTarget> queue(workArena);
    Base::Array<VisitedTarget> visited(workArena);
    if (!queue.Push({startServer, static_cast<uint16_t>(startPort)}).IsOk()) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");
    }

    result.BeginObject();
    result.Key("name");
    result.Text(domainName);
    result.Key("type");
    result.Text(Base::TextView::FromCString(recordTypeName));
    result.Key("hops");
    result.BeginArray();

    bool truncated = false;
    size_t queueIndex = 0;
    size_t hopIndex = 0;

    while (queueIndex < queue.Count()) {
        if (hopIndex >= MAX_HOPS) {
            truncated = true;
            break;
        }
        const int64_t nowMs = System::MonotonicMs();
        const int64_t remainingMs = context.deadlineMs - nowMs;
        if (remainingMs <= RESERVE_DEADLINE_MS) {
            truncated = true;
            break;
        }

        const HopTarget target = queue.At(queueIndex);
        ++queueIndex;

        if (IsVisited(visited, target.address, target.port)) {
            continue;
        }
        const bool isLocal = Platform::IsLocalDnsAddress(target.address);
        if (!visited.Push({isLocal, target.address, target.port}).IsOk()) {
            truncated = true;
            break;
        }

        int64_t hopBudgetMs = remainingMs - RESERVE_DEADLINE_MS;
        if (hopBudgetMs > HOP_TIMEOUT_MS) {
            hopBudgetMs = HOP_TIMEOUT_MS;
        }
        const int64_t hopDeadlineMs = nowMs + hopBudgetMs;

        Base::TextView program = Base::TextView::FromCString("");
        int processId = 0;
        if (isLocal) {
            FindUdpOwner(portOwners, target.port, program, processId);
        }

        Platform::DnsReply reply(workArena);
        const Base::Status queryStatus = Platform::QueryDns(workArena, target.address, target.port, domainName, recordType, hopDeadlineMs, reply);

        result.BeginObject();
        result.Key("index");
        result.Uint64(static_cast<uint64_t>(hopIndex));
        result.Key("address");
        result.Text(target.address);
        result.Key("port");
        result.Uint64(static_cast<uint64_t>(target.port));
        result.Key("isLocal");
        result.Bool(isLocal);

        if (program.length > 0) {
            result.Key("program");
            result.Text(SafeRedact(workArena, program));
        }
        if (processId > 0) {
            result.Key("processId");
            result.Int64(static_cast<int64_t>(processId));
        }

        if (queryStatus.IsOk()) {
            result.Key("reply");
            result.BeginObject();
            result.Key("hasReply");
            result.Bool(reply.hasReply);
            result.Key("responseCode");
            result.Int64(static_cast<int64_t>(reply.responseCode));
            result.Key("responseName");
            result.Text(Base::TextView::FromCString(ResponseCodeName(reply.responseCode)));
            result.Key("elapsedMs");
            result.Int64(reply.elapsedMs);
            result.Key("usedTcp");
            result.Bool(reply.usedTcp);
            result.Key("answers");
            result.BeginArray();
            for (size_t answerIndex = 0; answerIndex < reply.answers.Count(); ++answerIndex) {
                const Platform::DnsAnswer& answer = reply.answers.At(answerIndex);
                result.BeginObject();
                result.Key("type");
                result.Text(Base::TextView::FromCString(RecordTypeName(answer.type)));
                result.Key("value");
                result.Text(SafeRedact(workArena, answer.value));
                result.Key("timeToLive");
                result.Uint64(static_cast<uint64_t>(answer.timeToLive));
                result.EndObject();
            }
            result.EndArray();
            result.EndObject();
        } else {
            result.Key("error");
            result.Text(Base::TextView::FromCString(queryStatus.message));
        }

        if (isLocal) {
            const char* upstreamSource = "unknown";
            Base::Array<Platform::DnsUpstream> upstreams(workArena);
            if (program.Equals(Base::TextView::FromCString("dnsmasq"))) {
                upstreamSource = "dhcp";
                CollectDnsmasqUpstreams(workArena, directories, target.port, domainName, upstreams);
            } else if (program.Equals(Base::TextView::FromCString("smartdns"))) {
                upstreamSource = "smartdns";
                CollectSmartdnsUpstreams(workArena, directories, upstreams);
            }

            result.Key("upstreamSource");
            result.Text(Base::TextView::FromCString(upstreamSource));
            result.Key("upstreams");
            result.BeginArray();
            for (size_t upstreamIndex = 0; upstreamIndex < upstreams.Count(); ++upstreamIndex) {
                const Platform::DnsUpstream& upstream = upstreams.At(upstreamIndex);
                const Base::TextView kindView = Base::TextView::FromCString(upstream.kind);
                const bool isUdp = kindView.Equals(Base::TextView::FromCString("udp"));
                const bool alreadyVisited = isUdp && IsVisited(visited, upstream.address, upstream.port);

                result.BeginObject();
                result.Key("kind");
                result.Text(kindView);
                result.Key("address");
                result.Text(SafeRedact(workArena, upstream.address));
                result.Key("port");
                result.Uint64(static_cast<uint64_t>(upstream.port));
                result.Key("alreadyVisited");
                result.Bool(alreadyVisited);
                result.EndObject();

                if (isUdp && !alreadyVisited) {
                    (void)queue.Push({upstream.address, upstream.port});
                }
            }
            result.EndArray();
        }

        result.EndObject();
        ++hopIndex;
    }

    result.EndArray();
    result.Key("truncated");
    result.Bool(truncated);
    Tools::WriteDataNotice(result);
    result.EndObject();

    return Base::Status::Ok();
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    TOOL_NAME,
    TOOL_TITLE,
    TOOL_DESCRIPTION,
    TOOL_SCHEMA,
    RiskLevel::READ_ONLY,
    nullptr,
    HandleDnsChain
};

}
