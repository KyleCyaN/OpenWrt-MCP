// DNS 查询客户端：构造查询报文、解析回答报文，并用 UDP 或 TCP 向服务器查询。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"

#include <stddef.h>
#include <stdint.h>

namespace Platform {

// 查询类型
enum class DnsRecordType : uint16_t { A = 1, CNAME = 5, AAAA = 28 };

// 一条回答；A 和 AAAA 的 value 是地址，CNAME 是域名；其他类型的记录不返回
struct DnsAnswer { DnsRecordType type; Base::TextView value; uint32_t timeToLive; };

// 一次查询的结果；responseCode 是 DNS 的 RCODE；没有收到回答时 hasReply 为 false
struct DnsReply {
    bool hasReply;
    int responseCode;
    bool isAuthoritative;
    bool usedTcp;
    int64_t elapsedMs;
    Base::Array<DnsAnswer> answers;
    explicit DnsReply(Base::Arena& arena);
};

// 域名是否合法：总长 1 到 253，每段 1 到 63 个字母、数字、'-'、'_'，结尾可以有一个 '.'
bool IsValidDomainName(Base::TextView name);

// 生成一个查询；output 至少 512 字节，length 为实际长度
[[nodiscard]] Base::Status BuildDnsQuery(uint16_t transactionId, Base::TextView name, DnsRecordType type, unsigned char* output, size_t outputBytes, size_t& length);

// 解析回答；编号、问题与查询不符时返回 INVALID_ARGUMENT；truncated 为 TC 标志
[[nodiscard]] Base::Status ParseDnsReply(Base::Arena& arena, const unsigned char* query, size_t queryLength, const unsigned char* data, size_t length, bool& truncated, DnsReply& reply);

// 向一个 DNS 服务器查询一次；serverAddress 是 IPv4 或 IPv6 地址（可以带 %接口名）；先用 UDP，回答被截断时改用 TCP。
// 超时或没有回答时返回 Ok 且 reply.hasReply 为 false；地址不合法返回 INVALID_ARGUMENT；拒绝连接返回 UNAVAILABLE
[[nodiscard]] Base::Status QueryDns(Base::Arena& arena, Base::TextView serverAddress, uint16_t port, Base::TextView name, DnsRecordType type, int64_t deadlineMs, DnsReply& reply);

}
