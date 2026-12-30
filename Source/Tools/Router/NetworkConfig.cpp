// 网络配置工具：修改逻辑接口或 VLAN 端口，支持预览、确认码与自动回滚。
// SPDX-License-Identifier: GPL-3.0-only
#include "Tools/ConfigChange.h"
#include "Tools/GuardSupport.h"
#include "Tools/Tool.h"
#include "Tools/ToolSupport.h"
#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Runtime.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/AddressText.h"
#include "Platform/NetworkGuard.h"
#include "Platform/UciRollback.h"
#include "Platform/UciStore.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

namespace Tools::NetworkConfig {
namespace {

const size_t LOCAL_ARENA_CHUNK = 65536;
const size_t LOCAL_ARENA_MAX = 8388608;
const size_t MAX_DNS_COUNT = 4;
const size_t MAX_VLAN_PORTS = 16;

const char* const ALLOWED_PARAMS[] = {
    "operation", "interface", "proto", "ipaddr", "netmask", "gateway",
    "dns", "mtu", "username", "password", "disabled",
    "vlan", "ports", "rollback_seconds", "confirm_code"
};

const char* const OPERATION_CHOICES[] = {"interface", "vlan_ports"};
const char* const PROTO_CHOICES[] = {"static", "dhcp", "dhcpv6", "pppoe", "none"};

struct PortSpec {
    Base::TextView port;
    bool tagged;
};

bool IsSupportedProto(Base::TextView proto)
{
    for (size_t index = 0; index < sizeof(PROTO_CHOICES) / sizeof(PROTO_CHOICES[0]); ++index) {
        if (proto.Equals(Base::TextView::FromCString(PROTO_CHOICES[index]))) {
            return true;
        }
    }
    return false;
}

const Platform::UciSection* FindInterfaceSection(const Platform::UciPackage& pkg, Base::TextView name)
{
    for (size_t index = 0; index < pkg.sectionCount; ++index) {
        const Platform::UciSection& sec = pkg.sections[index];
        if (sec.type.Equals(Base::TextView::FromCString("interface")) && sec.name.Equals(name)) {
            return &sec;
        }
    }
    return nullptr;
}

bool ParseSwitchPortNumber(Base::TextView text, uint64_t& portNum)
{
    if (text.data == nullptr || text.length == 0 || text.length > 2) {
        return false;
    }
    if (!text.ParseUint64(portNum)) {
        return false;
    }
    return portNum <= 15U;
}

Base::Status AddUciOption(Base::Array<Platform::UciOption>& options, Base::Arena& arena, const char* name, Base::TextView value)
{
    Base::TextView* valPtr = static_cast<Base::TextView*>(arena.Allocate(sizeof(Base::TextView), alignof(Base::TextView)));
    if (valPtr == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");
    }
    *valPtr = value;
    Platform::UciOption opt{};
    opt.name = Base::TextView::FromCString(name);
    opt.values = valPtr;
    opt.valueCount = 1;
    opt.isList = false;
    return options.Push(opt);
}

Base::Status HandleInterfaceOperation(
    ToolContext& context,
    const ToolArguments& args,
    const Json::JsonValue& arguments,
    const Platform::UciPackage& networkPkg,
    const ConfigChangeEnvironment* environment,
    Base::Arena& localArena,
    Base::Array<Platform::UciEdit>& edits,
    Base::Array<Base::TextView>& warnings)
{
    // 禁止传入 vlan_ports 专属参数
    Json::JsonValue dummy;
    if (arguments.FindMember("vlan", dummy) || arguments.FindMember("ports", dummy)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "vlan and ports are only valid for vlan_ports operation");
    }

    Base::TextView ifaceName{};
    Base::Status status = args.ReadText("interface", 64, ifaceName);
    if (!status.IsOk()) {
        return status;
    }
    if (ifaceName.length == 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "interface: required");
    }
    if (ifaceName.Equals(Base::TextView::FromCString("loopback"))) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "cannot modify loopback interface");
    }

    const Platform::UciSection* sec = FindInterfaceSection(networkPkg, ifaceName);
    if (sec == nullptr) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, "interface not found");
    }

    const Base::TextView existingProto = Platform::FindUciValue(*sec, "proto");
    if (existingProto.Equals(Base::TextView::FromCString("loopback"))) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "cannot modify loopback interface");
    }
    if (existingProto.length > 0 && !IsSupportedProto(existingProto)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "this interface type is not supported");
    }

    size_t protoChoice = SIZE_MAX;
    status = args.ReadChoice("proto", PROTO_CHOICES, sizeof(PROTO_CHOICES) / sizeof(PROTO_CHOICES[0]), protoChoice);
    if (!status.IsOk()) {
        return status;
    }
    const bool hasProto = (protoChoice != SIZE_MAX);
    const Base::TextView newProto = hasProto ? Base::TextView::FromCString(PROTO_CHOICES[protoChoice]) : existingProto;

    Base::TextView ipaddr{};
    status = args.ReadText("ipaddr", 64, ipaddr);
    if (!status.IsOk()) {
        return status;
    }
    if (ipaddr.length > 0) {
        const bool isIp = Platform::IsIpv4Address(ipaddr);
        bool isPrefix = false;
        if (!isIp && Platform::IsNetworkPrefix(ipaddr)) {
            size_t slashPos = 0;
            if (ipaddr.Find(Base::TextView::FromCString("/"), slashPos)) {
                isPrefix = Platform::IsIpv4Address(ipaddr.Slice(0, slashPos));
            }
        }
        if (!isIp && !isPrefix) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "ipaddr: invalid IPv4 address or prefix");
        }
    }

    Base::TextView netmask{};
    status = args.ReadText("netmask", 64, netmask);
    if (!status.IsOk()) {
        return status;
    }
    if (netmask.length > 0 && !Platform::IsIpv4Netmask(netmask)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "netmask: invalid IPv4 netmask");
    }

    Base::TextView gateway{};
    status = args.ReadText("gateway", 64, gateway);
    if (!status.IsOk()) {
        return status;
    }
    if (gateway.length > 0 && !Platform::IsIpv4Address(gateway)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "gateway: invalid IPv4 address");
    }

    Base::TextView username{};
    status = args.ReadText("username", 128, username);
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView password{};
    status = args.ReadText("password", 128, password);
    if (!status.IsOk()) {
        return status;
    }

    int64_t mtu = -1;
    status = args.ReadInt64("mtu", 576, 9200, mtu);
    if (!status.IsOk()) {
        return status;
    }

    bool disabledVal = false;
    Json::JsonValue disabledNode;
    const bool hasDisabled = arguments.FindMember("disabled", disabledNode) && disabledNode.Type() != Json::JsonType::NONE;
    if (hasDisabled) {
        status = args.ReadBool("disabled", disabledVal);
        if (!status.IsOk()) {
            return status;
        }
    }

    Base::Array<Base::TextView> dnsList(localArena);
    Json::JsonValue dnsNode;
    const bool hasDns = arguments.FindMember("dns", dnsNode) && dnsNode.Type() != Json::JsonType::NONE;
    if (hasDns) {
        if (dnsNode.Type() != Json::JsonType::ARRAY) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "dns: must be an array");
        }
        const size_t count = dnsNode.ItemCount();
        if (count > MAX_DNS_COUNT) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "dns: too many entries");
        }
        for (size_t index = 0; index < count; ++index) {
            Json::JsonValue item;
            if (!dnsNode.ItemAt(index, item)) {
                return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "dns: invalid item");
            }
            Base::TextView dnsIp{};
            if (!item.GetText(dnsIp) || (!Platform::IsIpv4Address(dnsIp) && !Platform::IsIpv6Address(dnsIp))) {
                return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "dns: invalid IP address");
            }
            status = dnsList.Push(dnsIp);
            if (!status.IsOk()) {
                return status;
            }
        }
    }

    const bool hasAnyChange = hasProto || ipaddr.length > 0 || netmask.length > 0 || gateway.length > 0 ||
                              hasDns || mtu >= 0 || username.length > 0 || password.length > 0 || hasDisabled;
    if (!hasAnyChange) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "at least one interface option must be specified");
    }

    // 校验协议约束
    if (newProto.Equals(Base::TextView::FromCString("static"))) {
        const Base::TextView effIp = ipaddr.length > 0 ? ipaddr : Platform::FindUciValue(*sec, "ipaddr");
        const Base::TextView effMask = netmask.length > 0 ? netmask : Platform::FindUciValue(*sec, "netmask");
        if (effIp.length == 0) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "static interface requires ipaddr");
        }
        size_t slashPos = 0;
        if (!effIp.Find(Base::TextView::FromCString("/"), slashPos) && effMask.length == 0) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "static interface requires netmask or CIDR prefix");
        }
    }

    const bool isPppoe = newProto.Equals(Base::TextView::FromCString("pppoe"));
    if ((username.length > 0 || password.length > 0) && !isPppoe) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "username and password are only valid for pppoe");
    }
    if (isPppoe) {
        const Base::TextView effUser = username.length > 0 ? username : Platform::FindUciValue(*sec, "username");
        const Base::TextView effPass = password.length > 0 ? password : Platform::FindUciValue(*sec, "password");
        if (effUser.length == 0 || effPass.length == 0) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "pppoe interface requires username and password");
        }
    }

    // 构建 UciOption 列表
    Base::Array<Platform::UciOption> options(localArena);
    if (hasProto) {
        status = AddUciOption(options, localArena, "proto", newProto);
        if (!status.IsOk()) return status;
        if (!newProto.Equals(existingProto)) {
            status = warnings.Push(Base::TextView::FromCString("Options of the previous protocol are kept but not used."));
            if (!status.IsOk()) return status;
        }
    }
    if (ipaddr.length > 0) {
        status = AddUciOption(options, localArena, "ipaddr", ipaddr);
        if (!status.IsOk()) return status;
        status = warnings.Push(Base::TextView::FromCString("After the change, connect to the new address and call uci_confirm before the deadline."));
        if (!status.IsOk()) return status;
    }
    if (netmask.length > 0) {
        status = AddUciOption(options, localArena, "netmask", netmask);
        if (!status.IsOk()) return status;
    }
    if (gateway.length > 0) {
        status = AddUciOption(options, localArena, "gateway", gateway);
        if (!status.IsOk()) return status;
    }
    if (username.length > 0) {
        status = AddUciOption(options, localArena, "username", username);
        if (!status.IsOk()) return status;
    }
    if (password.length > 0) {
        status = AddUciOption(options, localArena, "password", password);
        if (!status.IsOk()) return status;
    }
    if (mtu >= 0) {
        Base::TextBuffer mtuBuf(localArena, 16);
        status = mtuBuf.AppendInt64(mtu);
        if (!status.IsOk()) return status;
        const Base::TextView mtuView = Tools::CopyText(localArena, mtuBuf.View());
        if (mtuView.data == nullptr) return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");
        status = AddUciOption(options, localArena, "mtu", mtuView);
        if (!status.IsOk()) return status;
    }
    if (hasDisabled) {
        status = AddUciOption(options, localArena, "disabled", Base::TextView::FromCString(disabledVal ? "1" : "0"));
        if (!status.IsOk()) return status;
    }
    if (hasDns) {
        Base::TextView* dnsArr = nullptr;
        if (dnsList.Count() > 0) {
            dnsArr = static_cast<Base::TextView*>(localArena.Allocate(dnsList.Count() * sizeof(Base::TextView), alignof(Base::TextView)));
            if (dnsArr == nullptr) return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");
            for (size_t index = 0; index < dnsList.Count(); ++index) {
                dnsArr[index] = dnsList.At(index);
            }
        }
        Platform::UciOption dnsOpt{};
        dnsOpt.name = Base::TextView::FromCString("dns");
        dnsOpt.values = dnsArr;
        dnsOpt.valueCount = dnsList.Count();
        dnsOpt.isList = true;
        status = options.Push(dnsOpt);
        if (!status.IsOk()) return status;
    }

    Platform::UciOption* optPtr = static_cast<Platform::UciOption*>(
        localArena.Allocate(options.Count() * sizeof(Platform::UciOption), alignof(Platform::UciOption)));
    if (optPtr == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");
    }
    for (size_t index = 0; index < options.Count(); ++index) {
        optPtr[index] = options.At(index);
    }

    Platform::UciEdit edit{};
    edit.kind = Platform::UciEditKind::SET;
    edit.config = Base::TextView::FromCString("network");
    edit.section = ifaceName;
    edit.type = Base::TextView::FromCString("interface");
    edit.options = optPtr;
    edit.optionCount = options.Count();
    status = edits.Push(edit);
    if (!status.IsOk()) return status;

    // 检查当前连接接口警告
    bool knownConnection = false;
    if (environment == nullptr) {
        Platform::ConnectionAddress connAddr{};
        Base::Array<Platform::GuardedInterface> guarded(localArena);
        if (Platform::LoadGuardedInterfaces(localArena, context.deadlineMs, connAddr, guarded).IsOk() && connAddr.isKnown) {
            knownConnection = true;
            for (size_t index = 0; index < guarded.Count(); ++index) {
                if (guarded.At(index).name.Equals(ifaceName) && guarded.At(index).carriesConnection) {
                    status = warnings.Push(Base::TextView::FromCString("This change affects the interface that carries your current connection."));
                    if (!status.IsOk()) return status;
                    break;
                }
            }
        }
    }
    if (!knownConnection) {
        status = warnings.Push(Base::TextView::FromCString("It is not known which interface carries your current connection."));
        if (!status.IsOk()) return status;
    }

    return Base::Status::Ok();
}

Base::Status HandleVlanPortsOperation(
    const ToolArguments& args,
    const Json::JsonValue& arguments,
    const Platform::UciPackage& networkPkg,
    Base::Arena& localArena,
    Base::Array<Platform::UciEdit>& edits,
    Base::Array<Base::TextView>& warnings)
{
    // 禁止传入 interface 专属参数
    Json::JsonValue dummy;
    if (arguments.FindMember("interface", dummy) || arguments.FindMember("proto", dummy) ||
        arguments.FindMember("ipaddr", dummy) || arguments.FindMember("netmask", dummy) ||
        arguments.FindMember("gateway", dummy) || arguments.FindMember("dns", dummy) ||
        arguments.FindMember("mtu", dummy) || arguments.FindMember("username", dummy) ||
        arguments.FindMember("password", dummy) || arguments.FindMember("disabled", dummy)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "interface options are only valid for interface operation");
    }

    int64_t vlanId = 0;
    Base::Status status = args.ReadInt64("vlan", 1, 4094, vlanId);
    if (!status.IsOk()) {
        return status;
    }
    if (vlanId == 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "vlan: required");
    }

    Json::JsonValue portsNode;
    if (!arguments.FindMember("ports", portsNode) || portsNode.Type() == Json::JsonType::NONE) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "ports: required");
    }
    if (portsNode.Type() != Json::JsonType::ARRAY) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "ports: must be an array");
    }
    const size_t portCount = portsNode.ItemCount();
    if (portCount < 1 || portCount > MAX_VLAN_PORTS) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "ports: must contain 1 to 16 items");
    }

    Base::Array<PortSpec> portSpecs(localArena);
    for (size_t index = 0; index < portCount; ++index) {
        Json::JsonValue item;
        if (!portsNode.ItemAt(index, item) || item.Type() != Json::JsonType::OBJECT) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "ports: each item must be an object");
        }
        Json::JsonValue portVal;
        Json::JsonValue taggedVal;
        Base::TextView portName{};
        bool tagged = false;
        if (!item.FindMember("port", portVal) || !portVal.GetText(portName) || portName.length == 0) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "ports: port must be a non-empty string");
        }
        if (!item.FindMember("tagged", taggedVal) || !taggedVal.GetBool(tagged)) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "ports: tagged must be a boolean");
        }
        status = portSpecs.Push(PortSpec{portName, tagged});
        if (!status.IsOk()) return status;
    }

    bool hasDsa = false;
    bool hasSwconfig = false;
    for (size_t index = 0; index < networkPkg.sectionCount; ++index) {
        const Platform::UciSection& sec = networkPkg.sections[index];
        if (sec.type.Equals(Base::TextView::FromCString("bridge-vlan"))) {
            hasDsa = true;
        } else if (sec.type.Equals(Base::TextView::FromCString("switch_vlan"))) {
            hasSwconfig = true;
        }
    }

    if (!hasDsa && !hasSwconfig) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "this device has no VLAN configuration");
    }

    Base::TextBuffer vlanStrBuf(localArena, 16);
    status = vlanStrBuf.AppendInt64(vlanId);
    if (!status.IsOk()) return status;
    const Base::TextView vlanStr = vlanStrBuf.View();

    if (hasDsa) {
        const Platform::UciSection* targetSec = nullptr;
        size_t matchCount = 0;
        for (size_t index = 0; index < networkPkg.sectionCount; ++index) {
            const Platform::UciSection& sec = networkPkg.sections[index];
            if (sec.type.Equals(Base::TextView::FromCString("bridge-vlan"))) {
                if (Platform::FindUciValue(sec, "vlan").Equals(vlanStr)) {
                    targetSec = &sec;
                    ++matchCount;
                }
            }
        }
        if (matchCount > 1) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "this VLAN number is used more than once; change it with uci_apply");
        }
        if (targetSec == nullptr) {
            return Base::Status::Fail(Base::StatusCode::NOT_FOUND, "VLAN not found");
        }

        // 检查重复端口
        for (size_t i = 0; i < portSpecs.Count(); ++i) {
            for (size_t j = i + 1; j < portSpecs.Count(); ++j) {
                if (portSpecs.At(i).port.Equals(portSpecs.At(j).port)) {
                    return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "ports: duplicate port");
                }
            }
        }

        const Base::TextView deviceName = Platform::FindUciValue(*targetSec, "device");
        if (deviceName.length == 0) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "this VLAN has no bridge device");
        }
        const Platform::UciSection* devSec = nullptr;
        for (size_t index = 0; index < networkPkg.sectionCount; ++index) {
            const Platform::UciSection& sec = networkPkg.sections[index];
            if (sec.type.Equals(Base::TextView::FromCString("device"))) {
                if (Platform::FindUciValue(sec, "name").Equals(deviceName)) {
                    devSec = &sec;
                    break;
                }
            }
        }

        // 校验每个端口都在 device 的 ports 列表中
        for (size_t pIndex = 0; pIndex < portSpecs.Count(); ++pIndex) {
            const Base::TextView reqPort = portSpecs.At(pIndex).port;
            bool foundPort = false;
            if (devSec != nullptr) {
                for (size_t oIndex = 0; oIndex < devSec->optionCount; ++oIndex) {
                    const Platform::UciOption& opt = devSec->options[oIndex];
                    if (opt.name.Equals(Base::TextView::FromCString("ports"))) {
                        for (size_t vIndex = 0; vIndex < opt.valueCount; ++vIndex) {
                            if (opt.values[vIndex].Equals(reqPort)) {
                                foundPort = true;
                                break;
                            }
                        }
                    }
                }
            }
            if (!foundPort) {
                return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "port not found in bridge device");
            }
        }

        Base::TextView* formattedPorts = static_cast<Base::TextView*>(
            localArena.Allocate(portSpecs.Count() * sizeof(Base::TextView), alignof(Base::TextView)));
        if (formattedPorts == nullptr) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");
        }
        for (size_t index = 0; index < portSpecs.Count(); ++index) {
            Base::TextBuffer portBuf(localArena, 128);
            status = portBuf.Append(portSpecs.At(index).port);
            if (!status.IsOk()) return status;
            status = portBuf.Append(Base::TextView::FromCString(portSpecs.At(index).tagged ? ":t" : ":u*"));
            if (!status.IsOk()) return status;
            formattedPorts[index] = Tools::CopyText(localArena, portBuf.View());
            if (formattedPorts[index].data == nullptr) {
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");
            }
        }

        Platform::UciOption* optPtr = static_cast<Platform::UciOption*>(
            localArena.Allocate(sizeof(Platform::UciOption), alignof(Platform::UciOption)));
        if (optPtr == nullptr) return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");
        optPtr->name = Base::TextView::FromCString("ports");
        optPtr->values = formattedPorts;
        optPtr->valueCount = portSpecs.Count();
        optPtr->isList = true;

        Platform::UciEdit edit{};
        edit.kind = Platform::UciEditKind::SET;
        edit.config = Base::TextView::FromCString("network");
        edit.section = targetSec->name;
        edit.type = Base::TextView::FromCString("bridge-vlan");
        edit.options = optPtr;
        edit.optionCount = 1;
        status = edits.Push(edit);
        if (!status.IsOk()) return status;
    } else {
        // swconfig 模式
        const Platform::UciSection* targetSec = nullptr;
        size_t matchCount = 0;
        for (size_t index = 0; index < networkPkg.sectionCount; ++index) {
            const Platform::UciSection& sec = networkPkg.sections[index];
            if (sec.type.Equals(Base::TextView::FromCString("switch_vlan"))) {
                const Base::TextView v1 = Platform::FindUciValue(sec, "vlan");
                const Base::TextView v2 = Platform::FindUciValue(sec, "vid");
                if (v1.Equals(vlanStr) || v2.Equals(vlanStr)) {
                    targetSec = &sec;
                    ++matchCount;
                }
            }
        }
        if (matchCount > 1) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "this VLAN number is used more than once; change it with uci_apply");
        }
        if (targetSec == nullptr) {
            return Base::Status::Fail(Base::StatusCode::NOT_FOUND, "VLAN not found");
        }

        // 校验新端口都是 0 到 15 的数字，且没有重复端口
        bool seenNewPorts[16] = {false};
        for (size_t index = 0; index < portSpecs.Count(); ++index) {
            uint64_t num = 0;
            if (!ParseSwitchPortNumber(portSpecs.At(index).port, num)) {
                return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "ports: swconfig port must be 0 to 15");
            }
            if (seenNewPorts[num]) {
                return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "ports: duplicate port");
            }
            seenNewPorts[num] = true;
        }

        // 识别同一个 switch 所有 VLAN 中都出现的端口（CPU 端口）
        const Base::TextView switchDev = Platform::FindUciValue(*targetSec, "device");
        bool portInAllVlans[16];
        for (size_t index = 0; index < 16; ++index) {
            portInAllVlans[index] = true;
        }
        size_t switchVlanCount = 0;
        for (size_t index = 0; index < networkPkg.sectionCount; ++index) {
            const Platform::UciSection& sec = networkPkg.sections[index];
            if (!sec.type.Equals(Base::TextView::FromCString("switch_vlan"))) {
                continue;
            }
            if (switchDev.length > 0 && !Platform::FindUciValue(sec, "device").Equals(switchDev)) {
                continue;
            }
            ++switchVlanCount;
            bool seenInThisVlan[16] = {false};
            const Base::TextView curPorts = Platform::FindUciValue(sec, "ports");
            size_t pos = 0;
            while (pos < curPorts.length) {
                while (pos < curPorts.length && curPorts.data[pos] == ' ') {
                    ++pos;
                }
                size_t end = pos;
                while (end < curPorts.length && curPorts.data[end] != ' ') {
                    ++end;
                }
                if (end > pos) {
                    Base::TextView token = curPorts.Slice(pos, end - pos);
                    if (token.EndsWith(Base::TextView::FromCString("t"))) {
                        token = token.Slice(0, token.length - 1);
                    }
                    uint64_t pNum = 0;
                    if (ParseSwitchPortNumber(token, pNum)) {
                        seenInThisVlan[pNum] = true;
                    }
                }
                pos = end;
            }
            for (size_t p = 0; p < 16; ++p) {
                if (!seenInThisVlan[p]) {
                    portInAllVlans[p] = false;
                }
            }
        }

        if (switchVlanCount > 0) {
            for (size_t p = 0; p < 16; ++p) {
                if (!portInAllVlans[p]) {
                    continue;
                }
                bool kept = false;
                for (size_t index = 0; index < portSpecs.Count(); ++index) {
                    uint64_t reqNum = 0;
                    if (ParseSwitchPortNumber(portSpecs.At(index).port, reqNum) && reqNum == p) {
                        kept = true;
                        break;
                    }
                }
                if (!kept) {
                    return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "the CPU port must stay in this VLAN");
                }
            }
        }

        Base::TextBuffer portsBuf(localArena, 256);
        for (size_t index = 0; index < portSpecs.Count(); ++index) {
            if (index > 0) {
                status = portsBuf.Append(Base::TextView::FromCString(" "));
                if (!status.IsOk()) return status;
            }
            uint64_t num = 0;
            (void)ParseSwitchPortNumber(portSpecs.At(index).port, num);
            status = portsBuf.AppendUint64(num);
            if (!status.IsOk()) return status;
            if (portSpecs.At(index).tagged) {
                status = portsBuf.Append(Base::TextView::FromCString("t"));
                if (!status.IsOk()) return status;
            }
        }
        const Base::TextView portsText = Tools::CopyText(localArena, portsBuf.View());
        if (portsText.data == nullptr) return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");

        Base::Array<Platform::UciOption> options(localArena);
        status = AddUciOption(options, localArena, "ports", portsText);
        if (!status.IsOk()) return status;

        Platform::UciOption* optPtr = static_cast<Platform::UciOption*>(
            localArena.Allocate(sizeof(Platform::UciOption), alignof(Platform::UciOption)));
        if (optPtr == nullptr) return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");
        *optPtr = options.At(0);

        Platform::UciEdit edit{};
        edit.kind = Platform::UciEditKind::SET;
        edit.config = Base::TextView::FromCString("network");
        edit.section = targetSec->name;
        edit.type = Base::TextView::FromCString("switch_vlan");
        edit.options = optPtr;
        edit.optionCount = 1;
        status = edits.Push(edit);
        if (!status.IsOk()) return status;
    }

    status = warnings.Push(Base::TextView::FromCString("Changing VLAN ports can disconnect devices, including this one."));
    if (!status.IsOk()) return status;

    return Base::Status::Ok();
}

} // namespace

Base::Status ChangeNetwork(
    ToolContext& context,
    const Json::JsonValue& arguments,
    const ConfigChangeEnvironment* environment,
    Json::JsonWriter& result)
{
    ToolArguments args(context.arena, arguments);
    Base::Status status = args.AllowOnly(ALLOWED_PARAMS, sizeof(ALLOWED_PARAMS) / sizeof(ALLOWED_PARAMS[0]));
    if (!status.IsOk()) {
        return status;
    }

    size_t opChoice = SIZE_MAX;
    status = args.ReadChoice("operation", OPERATION_CHOICES, sizeof(OPERATION_CHOICES) / sizeof(OPERATION_CHOICES[0]), opChoice);
    if (!status.IsOk()) {
        return status;
    }
    if (opChoice == SIZE_MAX) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "operation: required");
    }

    int rollbackSeconds = 60;
    Base::TextView confirmCode{};
    status = ReadConfigChangeArguments(args, rollbackSeconds, confirmCode);
    if (!status.IsOk()) {
        return status;
    }

    Policy::ToolGuard* guard = nullptr;
    status = RequireGuard(context, guard);
    if (!status.IsOk()) {
        return status;
    }

    Base::Arena localArena(LOCAL_ARENA_CHUNK, LOCAL_ARENA_MAX);
    const Platform::UciDirectories& directories =
        (environment != nullptr && environment->directories != nullptr)
            ? *environment->directories
            : Platform::SYSTEM_UCI_DIRECTORIES;

    Platform::UciPackage networkPkg{};
    status = Platform::ReadUciPackage(localArena, directories, Base::TextView::FromCString("network"), true, networkPkg);
    if (!status.IsOk()) {
        return status;
    }

    Base::Array<Platform::UciEdit> edits(localArena);
    Base::Array<Base::TextView> warnings(localArena);

    if (opChoice == 0) {
        status = HandleInterfaceOperation(context, args, arguments, networkPkg, environment, localArena, edits, warnings);
    } else {
        status = HandleVlanPortsOperation(args, arguments, networkPkg, localArena, edits, warnings);
    }
    if (!status.IsOk()) {
        return status;
    }

    ConfigChangeRequest request{};
    request.toolName = "network_config";
    request.edits = &edits;
    request.warnings = &warnings;
    request.rollbackSeconds = rollbackSeconds;
    request.confirmCode = confirmCode;
    request.environment = environment;

    return RunConfigChange(context, request, result);
}

namespace {

Base::Status Handle(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    return ChangeNetwork(context, arguments, nullptr, result);
}

} // namespace

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "network_config",
    "Change network settings",
    "Change one logical interface or the ports of one VLAN, with preview, confirm code and automatic rollback. Handles both DSA and swconfig devices.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"operation\"],\"properties\":{\"operation\":{\"type\":\"string\",\"enum\":[\"interface\",\"vlan_ports\"],\"description\":\"Operation to perform.\"},\"interface\":{\"type\":\"string\",\"maxLength\":64,\"description\":\"Logical interface name.\"},\"proto\":{\"type\":\"string\",\"enum\":[\"static\",\"dhcp\",\"dhcpv6\",\"pppoe\",\"none\"],\"description\":\"Interface protocol.\"},\"ipaddr\":{\"type\":\"string\",\"maxLength\":64,\"description\":\"IPv4 address or CIDR prefix.\"},\"netmask\":{\"type\":\"string\",\"maxLength\":64,\"description\":\"IPv4 netmask.\"},\"gateway\":{\"type\":\"string\",\"maxLength\":64,\"description\":\"IPv4 gateway.\"},\"dns\":{\"type\":\"array\",\"maxItems\":4,\"items\":{\"type\":\"string\",\"maxLength\":64},\"description\":\"DNS server addresses.\"},\"mtu\":{\"type\":\"integer\",\"minimum\":576,\"maximum\":9200,\"description\":\"Interface MTU.\"},\"username\":{\"type\":\"string\",\"maxLength\":128,\"description\":\"PPPoE username.\"},\"password\":{\"type\":\"string\",\"maxLength\":128,\"description\":\"PPPoE password.\"},\"disabled\":{\"type\":\"boolean\",\"description\":\"Disable interface.\"},\"vlan\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":4094,\"description\":\"VLAN ID.\"},\"ports\":{\"type\":\"array\",\"minItems\":1,\"maxItems\":16,\"items\":{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"port\",\"tagged\"],\"properties\":{\"port\":{\"type\":\"string\",\"maxLength\":32},\"tagged\":{\"type\":\"boolean\"}}},\"description\":\"VLAN ports.\"},\"rollback_seconds\":{\"type\":\"integer\",\"minimum\":30,\"maximum\":600,\"default\":60,\"description\":\"Seconds before automatic rollback.\"},\"confirm_code\":{\"type\":\"string\",\"maxLength\":10,\"description\":\"Confirmation code from preview.\"}}}",
    RiskLevel::DANGEROUS,
    IsConfigChangeAvailable,
    Handle
};

}
