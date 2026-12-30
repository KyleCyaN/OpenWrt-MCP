// 抓包过滤条件构造实现：严格校验协议、IP 地址与端口后生成参数词列表。
// SPDX-License-Identifier: GPL-3.0-only
#include "Platform/CaptureFilter.h"

#include "Base/TextBuffer.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>

namespace Platform {

namespace {

const char* const ALLOWED_PROTOCOLS[] = {
    "tcp", "udp", "icmp", "icmp6", "arp", "ip", "ip6"
};

bool IsAllowedProtocol(Base::TextView protocol, const char*& canonicalProtocol)
{
    for (size_t index = 0; index < sizeof(ALLOWED_PROTOCOLS) / sizeof(ALLOWED_PROTOCOLS[0]); ++index) {
        if (protocol.Equals(Base::TextView::FromCString(ALLOWED_PROTOCOLS[index]))) {
            canonicalProtocol = ALLOWED_PROTOCOLS[index];
            return true;
        }
    }
    return false;
}

bool SupportsPort(Base::TextView protocol)
{
    if (protocol.length == 0) {
        return true;
    }
    return protocol.Equals(Base::TextView::FromCString("tcp")) ||
           protocol.Equals(Base::TextView::FromCString("udp"));
}

bool CopyIpAddress(Base::Arena& arena, Base::TextView text, const char*& outText)
{
    if (text.length == 0 || text.length >= 64) {
        return false;
    }
    char buffer[64];
    for (size_t index = 0; index < text.length; ++index) {
        if (text.data[index] == '\0') {
            return false;
        }
        buffer[index] = text.data[index];
    }
    buffer[text.length] = '\0';

    struct in_addr ipv4Address;
    struct in6_addr ipv6Address;
    if (inet_pton(AF_INET, buffer, &ipv4Address) != 1 &&
        inet_pton(AF_INET6, buffer, &ipv6Address) != 1) {
        return false;
    }

    char* copy = static_cast<char*>(arena.Allocate(text.length + 1, 1));
    if (copy == nullptr) {
        return false;
    }
    memcpy(copy, buffer, text.length + 1);
    outText = copy;
    return true;
}

Base::Status FormatPort(Base::Arena& arena, uint16_t port, const char*& outText)
{
    Base::TextBuffer buffer(arena, 16);
    const Base::Status appendStatus = buffer.AppendUint64(static_cast<uint64_t>(port));
    if (!appendStatus.IsOk()) {
        return appendStatus;
    }
    return buffer.ToCString(outText);
}

Base::Status PushWord(Base::Array<const char*>& words, const char* word)
{
    return words.Push(word);
}

Base::Status PushAndIfNeeded(Base::Array<const char*>& words, bool& hasPrevious)
{
    if (hasPrevious) {
        const Base::Status status = PushWord(words, "and");
        if (!status.IsOk()) {
            return status;
        }
    }
    hasPrevious = true;
    return Base::Status::Ok();
}

}

Base::Status BuildCaptureFilter(Base::Arena& arena, const CaptureFilter& filter, Base::Array<const char*>& words)
{
    const char* protocolText = nullptr;
    if (filter.protocol.length > 0) {
        if (!IsAllowedProtocol(filter.protocol, protocolText)) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "protocol: unsupported value");
        }
    }

    if (filter.port != 0 && !SupportsPort(filter.protocol)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "port: requires tcp, udp, or no protocol");
    }

    const char* hostText = nullptr;
    if (filter.host.length > 0) {
        if (!CopyIpAddress(arena, filter.host, hostText)) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "host: must be an IP address");
        }
    }

    const char* excludeHostText = nullptr;
    if (filter.excludeHost.length > 0) {
        if (!CopyIpAddress(arena, filter.excludeHost, excludeHostText)) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "host: must be an IP address");
        }
    }

    bool hasPrevious = false;
    if (protocolText != nullptr) {
        const Base::Status status = PushWord(words, protocolText);
        if (!status.IsOk()) {
            return status;
        }
        hasPrevious = true;
    }

    if (hostText != nullptr) {
        Base::Status status = PushAndIfNeeded(words, hasPrevious);
        if (!status.IsOk()) {
            return status;
        }
        status = PushWord(words, "host");
        if (!status.IsOk()) {
            return status;
        }
        status = PushWord(words, hostText);
        if (!status.IsOk()) {
            return status;
        }
    }

    if (filter.port != 0) {
        Base::Status status = PushAndIfNeeded(words, hasPrevious);
        if (!status.IsOk()) {
            return status;
        }
        status = PushWord(words, "port");
        if (!status.IsOk()) {
            return status;
        }
        const char* portText = nullptr;
        status = FormatPort(arena, filter.port, portText);
        if (!status.IsOk()) {
            return status;
        }
        status = PushWord(words, portText);
        if (!status.IsOk()) {
            return status;
        }
    }

    if (excludeHostText != nullptr || filter.excludePort != 0) {
        Base::Status status = PushAndIfNeeded(words, hasPrevious);
        if (!status.IsOk()) {
            return status;
        }
        status = PushWord(words, "not");
        if (!status.IsOk()) {
            return status;
        }
        status = PushWord(words, "(");
        if (!status.IsOk()) {
            return status;
        }

        bool hasExcludePart = false;
        if (excludeHostText != nullptr) {
            status = PushWord(words, "host");
            if (!status.IsOk()) {
                return status;
            }
            status = PushWord(words, excludeHostText);
            if (!status.IsOk()) {
                return status;
            }
            hasExcludePart = true;
        }

        if (filter.excludePort != 0) {
            if (hasExcludePart) {
                status = PushWord(words, "and");
                if (!status.IsOk()) {
                    return status;
                }
            }
            status = PushWord(words, "port");
            if (!status.IsOk()) {
                return status;
            }
            const char* excludePortText = nullptr;
            status = FormatPort(arena, filter.excludePort, excludePortText);
            if (!status.IsOk()) {
                return status;
            }
            status = PushWord(words, excludePortText);
            if (!status.IsOk()) {
                return status;
            }
        }

        status = PushWord(words, ")");
        if (!status.IsOk()) {
            return status;
        }
    }

    return Base::Status::Ok();
}

}
