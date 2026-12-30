// network_probe 工具：对单个目标执行有限次数的 ping、TCP 连接或 DNS 探测。
// SPDX-License-Identifier: GPL-3.0-only
#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/DnsClient.h"
#include "Platform/NetworkProber.h"
#include "Platform/ProbeTarget.h"
#include "Policy/ToolGuard.h"
#include "System/Clock.h"
#include "System/StateFile.h"
#include "Tools/GuardSupport.h"
#include "Tools/Tool.h"
#include "Tools/ToolSupport.h"

#include <ifaddrs.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

namespace {

const size_t LOCAL_ARENA_CHUNK = 65536;
const size_t LOCAL_ARENA_MAX = 8388608;
const int64_t RATE_WINDOW_MS = 60000;
const size_t RATE_LIMIT_MAX = 20;
const int PROBE_INTERVAL_MS = 200;

const char* const ALLOWED_PARAMS[] = {
    "target", "type", "port", "query", "count", "timeoutMs"
};

const char* const PROBE_TYPES[] = {
    "ping", "tcp", "dns"
};

bool IsIpv4MappedIpv6(const Platform::ProbeAddress& address)
{
    if (address.family != 6) {
        return false;
    }
    for (size_t index = 0; index < 10; ++index) {
        if (address.bytes[index] != 0) {
            return false;
        }
    }
    return address.bytes[10] == 0xFF && address.bytes[11] == 0xFF;
}

bool IsLocalInterfaceAddress(const Platform::ProbeAddress& target)
{
    struct ifaddrs* ifList = nullptr;
    if (getifaddrs(&ifList) != 0 || ifList == nullptr) {
        return false;
    }
    bool ipv4Mapped = IsIpv4MappedIpv6(target);
    bool matched = false;
    for (struct ifaddrs* entry = ifList; entry != nullptr; entry = entry->ifa_next) {
        if (entry->ifa_addr == nullptr) {
            continue;
        }
        if (target.family == 4 && entry->ifa_addr->sa_family == AF_INET) {
            const struct sockaddr_in* addr4 = reinterpret_cast<const struct sockaddr_in*>(entry->ifa_addr);
            if (memcmp(&addr4->sin_addr, target.bytes, 4) == 0) {
                matched = true;
                break;
            }
        } else if (ipv4Mapped && entry->ifa_addr->sa_family == AF_INET) {
            const struct sockaddr_in* addr4 = reinterpret_cast<const struct sockaddr_in*>(entry->ifa_addr);
            if (memcmp(&addr4->sin_addr, target.bytes + 12, 4) == 0) {
                matched = true;
                break;
            }
        } else if (target.family == 6 && entry->ifa_addr->sa_family == AF_INET6) {
            const struct sockaddr_in6* addr6 = reinterpret_cast<const struct sockaddr_in6*>(entry->ifa_addr);
            if (memcmp(&addr6->sin6_addr, target.bytes, 16) == 0) {
                matched = true;
                break;
            }
        }
    }
    freeifaddrs(ifList);
    return matched;
}

bool HasProbeGrant(const Policy::ToolGrants& grants, Base::TextView value)
{
    return Policy::HasGrant(grants.probeTargets, value) ||
           Policy::HasGrant(grants.probeTargets, Base::TextView::FromCString("*"));
}

Base::Status ResolveFirstAddress(Base::Arena& arena, Base::TextView domain, Platform::ProbeAddress& outAddress)
{
    const char* domainCstr = Tools::CopyCString(arena, domain);
    if (domainCstr == nullptr) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "target: invalid domain name");
    }

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo* result = nullptr;
    int gaiCode = getaddrinfo(domainCstr, nullptr, &hints, &result);
    if (gaiCode != 0 || result == nullptr) {
        if (result != nullptr) {
            freeaddrinfo(result);
        }
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "cannot resolve the target");
    }

    bool found = false;
    for (struct addrinfo* entry = result; entry != nullptr; entry = entry->ai_next) {
        if (entry->ai_family == AF_INET && entry->ai_addr != nullptr) {
            const struct sockaddr_in* addr4 = reinterpret_cast<const struct sockaddr_in*>(entry->ai_addr);
            outAddress.family = 4;
            memset(outAddress.bytes, 0, sizeof(outAddress.bytes));
            memcpy(outAddress.bytes, &addr4->sin_addr, 4);
            outAddress.scopeId = 0;
            found = true;
            break;
        }
        if (entry->ai_family == AF_INET6 && entry->ai_addr != nullptr) {
            const struct sockaddr_in6* addr6 = reinterpret_cast<const struct sockaddr_in6*>(entry->ai_addr);
            outAddress.family = 6;
            memcpy(outAddress.bytes, &addr6->sin6_addr, 16);
            outAddress.scopeId = addr6->sin6_scope_id;
            found = true;
            break;
        }
    }
    freeaddrinfo(result);

    if (!found) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "cannot resolve the target");
    }
    return Base::Status::Ok();
}

Base::Status CheckAndUpdateRateLimit(Base::Arena& arena, const char* stateDirectory, int64_t deadlineMs)
{
    int64_t lockDeadline = System::MonotonicMs() + 2000;
    if (deadlineMs < lockDeadline) {
        lockDeadline = deadlineMs;
    }

    System::StateLock lock;
    Base::Status lockStatus = lock.Acquire(stateDirectory, "probe-rate", lockDeadline);
    if (!lockStatus.IsOk()) {
        return lockStatus;
    }

    Base::TextBuffer existing(arena, 65536);
    Base::Status readStatus = System::ReadStateFile(stateDirectory, "probe-rate", existing);
    if (!readStatus.IsOk() && readStatus.code != Base::StatusCode::NOT_FOUND) {
        return readStatus;
    }

    int64_t nowMs = System::MonotonicMs();
    Base::Array<int64_t> recentTimestamps(arena);

    Base::TextView remaining = existing.View();
    size_t pos = 0;
    while (pos < remaining.length) {
        size_t lineEnd = pos;
        while (lineEnd < remaining.length && remaining.data[lineEnd] != '\n') {
            ++lineEnd;
        }
        Base::TextView line = remaining.Slice(pos, lineEnd - pos).Trim();
        if (line.length > 0) {
            int64_t ts = 0;
            if (line.ParseInt64(ts)) {
                if (ts <= nowMs && (nowMs - ts) < RATE_WINDOW_MS) {
                    Base::Status pushStatus = recentTimestamps.Push(ts);
                    if (!pushStatus.IsOk()) {
                        return pushStatus;
                    }
                }
            }
        }
        pos = lineEnd + 1;
    }

    if (recentTimestamps.Count() >= RATE_LIMIT_MAX) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "too many probes; try again later");
    }

    Base::Status pushNow = recentTimestamps.Push(nowMs);
    if (!pushNow.IsOk()) {
        return pushNow;
    }

    Base::TextBuffer updated(arena, 65536);
    for (size_t index = 0; index < recentTimestamps.Count(); ++index) {
        Base::Status appendNum = updated.AppendInt64(recentTimestamps.At(index));
        if (!appendNum.IsOk()) {
            return appendNum;
        }
        Base::Status appendNl = updated.Append(Base::TextView::FromCString("\n"));
        if (!appendNl.IsOk()) {
            return appendNl;
        }
    }

    return System::WriteStateFile(stateDirectory, "probe-rate", updated.View());
}

const char* DnsTypeName(Platform::DnsRecordType recordType)
{
    if (recordType == Platform::DnsRecordType::A) {
        return "A";
    }
    if (recordType == Platform::DnsRecordType::AAAA) {
        return "AAAA";
    }
    if (recordType == Platform::DnsRecordType::CNAME) {
        return "CNAME";
    }
    return "UNKNOWN";
}

Base::Status Handle(Tools::ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    Tools::ToolArguments args(context.arena, arguments);
    Base::Status status = args.AllowOnly(ALLOWED_PARAMS, sizeof(ALLOWED_PARAMS) / sizeof(ALLOWED_PARAMS[0]));
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView targetText{nullptr, 0};
    status = args.ReadText("target", 253, targetText);
    if (!status.IsOk()) {
        return status;
    }
    if (targetText.length == 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "target: required");
    }

    size_t typeIndex = 3;
    status = args.ReadChoice("type", PROBE_TYPES, sizeof(PROBE_TYPES) / sizeof(PROBE_TYPES[0]), typeIndex);
    if (!status.IsOk()) {
        return status;
    }
    if (typeIndex >= 3) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "type: required");
    }

    int64_t portValue = -1;
    status = args.ReadInt64("port", 1, 65535, portValue);
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView queryText{nullptr, 0};
    status = args.ReadText("query", 253, queryText);
    if (!status.IsOk()) {
        return status;
    }

    int64_t countValue = 3;
    status = args.ReadInt64("count", 1, 5, countValue);
    if (!status.IsOk()) {
        return status;
    }

    int64_t timeoutMsValue = 1000;
    status = args.ReadInt64("timeoutMs", 100, 5000, timeoutMsValue);
    if (!status.IsOk()) {
        return status;
    }

    if (typeIndex == 0) {
        if (portValue != -1) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "port: not allowed for ping");
        }
        if (queryText.length > 0) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "query: not allowed for ping");
        }
        portValue = 0;
    } else if (typeIndex == 1) {
        if (portValue == -1) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "port: required");
        }
        if (queryText.length > 0) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "query: not allowed for tcp");
        }
    } else {
        if (portValue == -1) {
            portValue = 53;
        }
        if (queryText.length == 0) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "query: required");
        }
        if (!Platform::IsValidDomainName(queryText)) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "query: invalid domain name");
        }
    }

    Policy::ToolGuard* guard = nullptr;
    status = Tools::RequireGuard(context, guard);
    if (!status.IsOk()) {
        return status;
    }

    Base::Arena localArena(LOCAL_ARENA_CHUNK, LOCAL_ARENA_MAX);
    const Policy::ToolGrants& grants = guard->Grants();

    Platform::ProbeAddress targetAddress;
    Base::TextView addressText{nullptr, 0};
    bool isLiteralAddress = Platform::ParseProbeAddress(targetText, targetAddress);

    if (isLiteralAddress) {
        status = Platform::FormatProbeAddress(localArena, targetAddress, addressText);
        if (!status.IsOk()) {
            return status;
        }
        Platform::AddressScope scope = Platform::ClassifyAddress(targetAddress);
        if (scope == Platform::AddressScope::FORBIDDEN || IsLocalInterfaceAddress(targetAddress)) {
            return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "this address cannot be probed");
        }
        if (scope == Platform::AddressScope::PUBLIC) {
            if (!HasProbeGrant(grants, targetText) && !HasProbeGrant(grants, addressText)) {
                return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED,
                                          "public targets must be allowed with list probe_target in /etc/config/openwrt-mcp");
            }
        }
        status = CheckAndUpdateRateLimit(localArena, guard->StateDirectory(), context.deadlineMs);
        if (!status.IsOk()) {
            return status;
        }
    } else {
        if (!Platform::IsValidDomainName(targetText)) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "target: invalid address or domain name");
        }
        status = CheckAndUpdateRateLimit(localArena, guard->StateDirectory(), context.deadlineMs);
        if (!status.IsOk()) {
            return status;
        }
        bool domainGranted = HasProbeGrant(grants, targetText);
        status = ResolveFirstAddress(localArena, targetText, targetAddress);
        if (!status.IsOk()) {
            return status;
        }
        status = Platform::FormatProbeAddress(localArena, targetAddress, addressText);
        if (!status.IsOk()) {
            return status;
        }
        Platform::AddressScope scope = Platform::ClassifyAddress(targetAddress);
        if (scope == Platform::AddressScope::FORBIDDEN || IsLocalInterfaceAddress(targetAddress)) {
            return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "this address cannot be probed");
        }
        if (scope == Platform::AddressScope::PUBLIC) {
            if (!domainGranted && !HasProbeGrant(grants, addressText)) {
                return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED,
                                          "public targets must be allowed with list probe_target in /etc/config/openwrt-mcp");
            }
        }
    }

    Base::TextBuffer auditBuffer(localArena, 1024);
    (void)auditBuffer.Append(Base::TextView::FromCString("probe "));
    (void)auditBuffer.Append(Base::TextView::FromCString(PROBE_TYPES[typeIndex]));
    (void)auditBuffer.Append(Base::TextView::FromCString(" "));
    (void)auditBuffer.Append(addressText);
    (void)auditBuffer.Append(Base::TextView::FromCString(" port="));
    (void)auditBuffer.AppendInt64(portValue);
    Tools::RecordChange(context, "network_probe", auditBuffer.View());

    int64_t totalDeadlineMs = context.deadlineMs - 3000;
    if (totalDeadlineMs <= System::MonotonicMs()) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, "deadline reached");
    }

    Base::Array<Platform::ProbeAttempt> attempts(localArena);
    Platform::DnsReply lastDnsReply(localArena);
    bool hasLastDnsReply = false;

    uint16_t echoId = static_cast<uint16_t>(static_cast<uint32_t>(getpid()) & 0xFFFFU);

    for (int64_t attemptIndex = 0; attemptIndex < countValue; ++attemptIndex) {
        if (attemptIndex > 0) {
            int64_t nowMs = System::MonotonicMs();
            int64_t remainingTotal = totalDeadlineMs - nowMs;
            if (remainingTotal <= 0) {
                break;
            }
            int sleepMs = remainingTotal < PROBE_INTERVAL_MS ? static_cast<int>(remainingTotal) : PROBE_INTERVAL_MS;
            (void)poll(nullptr, 0, sleepMs);
        }

        int64_t nowMs = System::MonotonicMs();
        if (nowMs >= totalDeadlineMs) {
            break;
        }
        int64_t attemptDeadlineMs = nowMs + timeoutMsValue;
        if (attemptDeadlineMs > totalDeadlineMs) {
            attemptDeadlineMs = totalDeadlineMs;
        }

        Platform::ProbeAttempt attempt{false, -1, "failed"};
        if (typeIndex == 0) {
            attempt = Platform::ProbeEcho(targetAddress, echoId, static_cast<uint16_t>(attemptIndex + 1), attemptDeadlineMs);
        } else if (typeIndex == 1) {
            attempt = Platform::ProbeTcp(targetAddress, static_cast<uint16_t>(portValue), attemptDeadlineMs);
        } else {
            Platform::DnsReply reply(localArena);
            Base::Status dnsStatus = Platform::QueryDns(localArena, addressText, static_cast<uint16_t>(portValue),
                                                        queryText, Platform::DnsRecordType::A, attemptDeadlineMs, reply);
            if (dnsStatus.IsOk() && reply.hasReply) {
                attempt = {true, reply.elapsedMs * 1000, ""};
                lastDnsReply = reply;
                hasLastDnsReply = true;
            } else if (dnsStatus.IsOk()) {
                attempt = {false, -1, "timeout"};
            } else {
                attempt = {false, -1, "failed"};
            }
        }

        Base::Status pushStatus = attempts.Push(attempt);
        if (!pushStatus.IsOk()) {
            break;
        }
    }

    int64_t successCount = 0;
    int64_t minUs = 0;
    int64_t maxUs = 0;
    int64_t sumUs = 0;
    for (size_t index = 0; index < attempts.Count(); ++index) {
        const Platform::ProbeAttempt& item = attempts.At(index);
        if (item.isSuccess) {
            if (successCount == 0 || item.elapsedMicroseconds < minUs) {
                minUs = item.elapsedMicroseconds;
            }
            if (successCount == 0 || item.elapsedMicroseconds > maxUs) {
                maxUs = item.elapsedMicroseconds;
            }
            sumUs += item.elapsedMicroseconds;
            ++successCount;
        }
    }
    int64_t avgUs = successCount > 0 ? (sumUs / successCount) : 0;

    result.BeginObject();
    result.Key("target");
    result.Text(targetText);
    result.Key("address");
    result.Text(addressText);
    result.Key("type");
    result.Text(Base::TextView::FromCString(PROBE_TYPES[typeIndex]));
    result.Key("port");
    result.Int64(portValue);

    result.Key("attempts");
    result.BeginArray();
    for (size_t index = 0; index < attempts.Count(); ++index) {
        const Platform::ProbeAttempt& item = attempts.At(index);
        result.BeginObject();
        result.Key("success");
        result.Bool(item.isSuccess);
        result.Key("elapsedUs");
        result.Int64(item.elapsedMicroseconds);
        result.Key("error");
        result.Text(Base::TextView::FromCString(item.error != nullptr ? item.error : ""));
        result.EndObject();
    }
    result.EndArray();

    result.Key("successCount");
    result.Int64(successCount);
    result.Key("minimumUs");
    result.Int64(minUs);
    result.Key("averageUs");
    result.Int64(avgUs);
    result.Key("maximumUs");
    result.Int64(maxUs);

    if (typeIndex == 2) {
        result.Key("dnsAnswers");
        result.BeginArray();
        if (hasLastDnsReply) {
            for (size_t index = 0; index < lastDnsReply.answers.Count(); ++index) {
                const Platform::DnsAnswer& ans = lastDnsReply.answers.At(index);
                result.BeginObject();
                result.Key("type");
                result.Text(Base::TextView::FromCString(DnsTypeName(ans.type)));
                result.Key("value");
                result.Text(ans.value);
                result.Key("ttl");
                result.Uint64(ans.timeToLive);
                result.EndObject();
            }
        }
        result.EndArray();
        result.Key("responseCode");
        result.Int64(hasLastDnsReply ? static_cast<int64_t>(lastDnsReply.responseCode) : -1);
    }

    Tools::WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}

}

namespace Tools::NetworkProbe {

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "network_probe",
    "Probe a host",
    "Send a few ping, TCP connect or DNS probes to one host. Private addresses are allowed; public targets must be allowed by the user with probe_target. This is not a port scanner.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"target\",\"type\"],\"properties\":{\"target\":{\"type\":\"string\",\"maxLength\":253,\"description\":\"Target IP address or domain name to probe.\"},\"type\":{\"type\":\"string\",\"enum\":[\"ping\",\"tcp\",\"dns\"],\"description\":\"Probe type.\"},\"port\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":65535,\"description\":\"Target port (required for tcp, optional default 53 for dns, not allowed for ping).\"},\"query\":{\"type\":\"string\",\"maxLength\":253,\"description\":\"Domain name to query (required for dns only).\"},\"count\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":5,\"default\":3,\"description\":\"Number of probe attempts.\"},\"timeoutMs\":{\"type\":\"integer\",\"minimum\":100,\"maximum\":5000,\"default\":1000,\"description\":\"Timeout per attempt in milliseconds.\"}}}",
    RiskLevel::RECOVERABLE,
    nullptr,
    Handle
};

}
