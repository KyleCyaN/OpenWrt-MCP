// socket_list 工具：列出本机正在监听的 TCP 套接字与已绑定的 UDP 套接字。
// SPDX-License-Identifier: GPL-3.0-only

#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/PluginState.h"
#include "Policy/Redactor.h"
#include "System/ProcFs.h"
#include "Tools/ToolSupport.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace Tools::SocketList {

namespace {
// 局部内存池大小与设备文本总字节上限
const size_t DATA_CHUNK_BYTES = 65536;
const size_t DATA_MAX_BYTES = 8388608;
const size_t MAX_DEVICE_TEXT_BYTES = 120000;

// 参数默认值与范围上限
const int64_t MIN_PORT = 1;
const int64_t MAX_PORT = 65535;
const int64_t MIN_LIMIT = 1;
const int64_t MAX_LIMIT = 500;
const int64_t DEFAULT_LIMIT = 200;

// 允许的参数名与协议选项
const char* const ALLOWED_ARGUMENTS[] = {"protocol", "port", "limit"};
const char* const PROTOCOL_CHOICES[] = {"tcp", "udp"};
const size_t PROTOCOL_TCP = 0;
const size_t PROTOCOL_UDP = 1;
const size_t PROTOCOL_ALL = 2;

// 状态文本与脱敏失败占位
const char* const STATE_LISTENING = "listening";
const char* const STATE_BOUND = "bound";
const char* const REDACT_FALLBACK = "***";

// 判断协议是否属于 TCP
bool IsTcpProtocol(const char* protocol)
{
    if (protocol == nullptr) {
        return false;
    }
    return strcmp(protocol, "tcp") == 0 || strcmp(protocol, "tcp6") == 0;
}

// 判断协议是否属于 UDP
bool IsUdpProtocol(const char* protocol)
{
    if (protocol == nullptr) {
        return false;
    }
    return strcmp(protocol, "udp") == 0 || strcmp(protocol, "udp6") == 0;
}

// 按字典序比较两段文本视图
int CompareTextView(Base::TextView left, Base::TextView right)
{
    const size_t commonLength = left.length < right.length ? left.length : right.length;
    if (commonLength > 0) {
        const int order = memcmp(left.data, right.data, commonLength);
        if (order != 0) {
            return order;
        }
    }
    if (left.length < right.length) {
        return -1;
    }
    if (left.length > right.length) {
        return 1;
    }
    return 0;
}

// 按端口、协议、地址升序比较两个端口记录
bool ComesBefore(const Platform::PortOwner& left, const Platform::PortOwner& right)
{
    if (left.socket.port != right.socket.port) {
        return left.socket.port < right.socket.port;
    }
    const char* leftProtocol = left.socket.protocol != nullptr ? left.socket.protocol : "";
    const char* rightProtocol = right.socket.protocol != nullptr ? right.socket.protocol : "";
    const int protocolOrder = strcmp(leftProtocol, rightProtocol);
    if (protocolOrder != 0) {
        return protocolOrder < 0;
    }
    return CompareTextView(left.socket.address, right.socket.address) < 0;
}

// 对筛选后的端口记录做原地排序
void SortPortOwners(Base::Array<Platform::PortOwner>& owners)
{
    const size_t count = owners.Count();
    for (size_t index = 1; index < count; ++index) {
        const Platform::PortOwner current = owners.At(index);
        size_t position = index;
        while (position > 0 && ComesBefore(current, owners.At(position - 1))) {
            owners.At(position) = owners.At(position - 1);
            --position;
        }
        owners.At(position) = current;
    }
}

// 检查端口记录是否符合协议与端口过滤条件
bool MatchesFilter(const Platform::PortOwner& owner, size_t protocolChoice, int64_t portFilter)
{
    if (protocolChoice == PROTOCOL_TCP && !IsTcpProtocol(owner.socket.protocol)) {
        return false;
    }
    if (protocolChoice == PROTOCOL_UDP && !IsUdpProtocol(owner.socket.protocol)) {
        return false;
    }
    if (portFilter > 0 && static_cast<int64_t>(owner.socket.port) != portFilter) {
        return false;
    }
    return true;
}

// 工具处理函数：校验参数、读取监听端口、过滤排序后输出 JSON
Base::Status HandleSocketList(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    ToolArguments reader(context.arena, arguments);
    Base::Status status = reader.AllowOnly(ALLOWED_ARGUMENTS, sizeof(ALLOWED_ARGUMENTS) / sizeof(ALLOWED_ARGUMENTS[0]));
    if (!status.IsOk()) {
        return status;
    }

    size_t protocolChoice = PROTOCOL_ALL;
    status = reader.ReadChoice("protocol", PROTOCOL_CHOICES, sizeof(PROTOCOL_CHOICES) / sizeof(PROTOCOL_CHOICES[0]), protocolChoice);
    if (!status.IsOk()) {
        return status;
    }

    int64_t portFilter = 0;
    status = reader.ReadInt64("port", MIN_PORT, MAX_PORT, portFilter);
    if (!status.IsOk()) {
        return status;
    }

    int64_t limit = DEFAULT_LIMIT;
    status = reader.ReadInt64("limit", MIN_LIMIT, MAX_LIMIT, limit);
    if (!status.IsOk()) {
        return status;
    }

    Base::Arena dataArena(DATA_CHUNK_BYTES, DATA_MAX_BYTES);
    Base::Array<Platform::PortOwner> allOwners(dataArena);
    status = Platform::LoadPortOwners(dataArena, System::PROC_ROOT, allOwners);
    if (!status.IsOk()) {
        return status;
    }

    Base::Array<Platform::PortOwner> filtered(dataArena);
    for (size_t index = 0; index < allOwners.Count(); ++index) {
        const Platform::PortOwner& owner = allOwners.At(index);
        if (MatchesFilter(owner, protocolChoice, portFilter)) {
            status = filtered.Push(owner);
            if (!status.IsOk()) {
                return status;
            }
        }
    }

    SortPortOwners(filtered);

    const size_t totalCount = filtered.Count();
    const size_t maxItems = static_cast<size_t>(limit);
    size_t writtenCount = 0;
    size_t deviceTextBytes = 0;
    bool truncated = false;

    result.BeginObject();
    result.Key("sockets");
    result.BeginArray();
    for (size_t index = 0; index < totalCount; ++index) {
        if (writtenCount >= maxItems) {
            truncated = true;
            break;
        }

        const Platform::PortOwner& owner = filtered.At(index);
        Base::TextView redactedProgram = Base::TextView::FromCString("");
        if (owner.processId > 0) {
            if (!Policy::RedactText(dataArena, owner.processName, redactedProgram).IsOk()) {
                redactedProgram = Base::TextView::FromCString(REDACT_FALLBACK);
            }
            if (deviceTextBytes + redactedProgram.length > MAX_DEVICE_TEXT_BYTES) {
                truncated = true;
                break;
            }
            deviceTextBytes += redactedProgram.length;
        }

        const char* protocolText = owner.socket.protocol != nullptr ? owner.socket.protocol : "";
        const char* stateText = IsTcpProtocol(protocolText) ? STATE_LISTENING : STATE_BOUND;

        result.BeginObject();
        result.Key("protocol");
        result.Text(Base::TextView::FromCString(protocolText));
        result.Key("address");
        result.Text(owner.socket.address);
        result.Key("port");
        result.Uint64(owner.socket.port);
        result.Key("state");
        result.Text(Base::TextView::FromCString(stateText));
        if (owner.processId > 0) {
            result.Key("processId");
            result.Int64(owner.processId);
            result.Key("program");
            result.Text(redactedProgram);
        }
        result.EndObject();
        ++writtenCount;
    }
    result.EndArray();
    result.Key("totalCount");
    result.Uint64(totalCount);
    result.Key("truncated");
    result.Bool(truncated);
    Tools::WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "socket_list",
    "List listening sockets",
    "Lists listening TCP sockets and bound UDP sockets, not established connections.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{\"protocol\":{\"type\":\"string\",\"enum\":[\"tcp\",\"udp\"],\"description\":\"Filter by protocol (tcp or udp, including IPv6).\"},\"port\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":65535,\"description\":\"Filter by port number.\"},\"limit\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":500,\"default\":200,\"description\":\"Maximum number of sockets to return.\"}}}",
    RiskLevel::READ_ONLY,
    nullptr,
    HandleSocketList
};

}
