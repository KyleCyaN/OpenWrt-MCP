// 工具 firewall_config：新增、修改或删除防火墙规则与端口转发，支持预览、确认码与自动回滚。
// SPDX-License-Identifier: GPL-3.0-only

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/AddressText.h"
#include "Platform/UciRollback.h"
#include "Platform/UciStore.h"
#include "Tools/ConfigChange.h"
#include "Tools/GuardSupport.h"
#include "Tools/Tool.h"
#include "Tools/ToolSupport.h"

#include <stddef.h>
#include <stdint.h>

namespace Tools::FirewallConfig {

Base::Status ChangeFirewall(
    ToolContext& context,
    const Json::JsonValue& arguments,
    const ConfigChangeEnvironment* environment,
    Json::JsonWriter& result);

}

namespace {

const size_t LOCAL_ARENA_CHUNK_BYTES = 65536;
const size_t LOCAL_ARENA_MAX_BYTES = 8388608;

const char* const ALLOWED_ARGUMENTS[] = {
    "operation",
    "name",
    "src",
    "dest",
    "proto",
    "src_ip",
    "dest_ip",
    "dest_port",
    "src_dport",
    "target",
    "family",
    "section",
    "rollback_seconds",
    "confirm_code"
};

const char* const OPERATIONS[] = {
    "rule_add",
    "redirect_add",
    "enable",
    "disable",
    "remove"
};

const char* const PROTOS[] = {
    "tcp",
    "udp",
    "tcpudp",
    "icmp",
    "all"
};

const char* const TARGETS[] = {
    "ACCEPT",
    "REJECT",
    "DROP"
};

const char* const FAMILIES[] = {
    "ipv4",
    "ipv6"
};

const uint16_t ATTACKED_PORTS[] = { 22, 23, 53, 80, 443, 445, 3389, 8080 };

bool IsValidEntryName(Base::TextView name)
{
    if (name.length < 1 || name.length > 64 || name.data == nullptr) {
        return false;
    }
    for (size_t index = 0; index < name.length; ++index) {
        const unsigned char ch = static_cast<unsigned char>(name.data[index]);
        if (ch < 0x20 || ch == 0x7f || ch == '"' || ch == '\'') {
            return false;
        }
    }
    return true;
}

bool IsValidAddressOrPrefix(Base::TextView text)
{
    return Platform::IsIpv4Address(text) || Platform::IsIpv6Address(text) || Platform::IsNetworkPrefix(text);
}

bool ParsePortRange(Base::TextView text, uint16_t& startPort, uint16_t& endPort)
{
    if (text.length == 0 || text.data == nullptr) {
        return false;
    }
    size_t dashPos = 0;
    if (text.Find(Base::TextView::FromCString("-"), dashPos)) {
        const Base::TextView left = text.Slice(0, dashPos);
        const Base::TextView right = text.Slice(dashPos + 1, text.length - dashPos - 1);
        uint64_t leftVal = 0;
        uint64_t rightVal = 0;
        if (!left.ParseUint64(leftVal) || !right.ParseUint64(rightVal)) {
            return false;
        }
        if (leftVal < 1 || leftVal > 65535 || rightVal < 1 || rightVal > 65535 || leftVal > rightVal) {
            return false;
        }
        startPort = static_cast<uint16_t>(leftVal);
        endPort = static_cast<uint16_t>(rightVal);
        return true;
    }
    uint64_t portVal = 0;
    if (!text.ParseUint64(portVal) || portVal < 1 || portVal > 65535) {
        return false;
    }
    startPort = static_cast<uint16_t>(portVal);
    endPort = static_cast<uint16_t>(portVal);
    return true;
}

bool RangeContainsAttackedPort(uint16_t startPort, uint16_t endPort)
{
    for (size_t index = 0; index < sizeof(ATTACKED_PORTS) / sizeof(ATTACKED_PORTS[0]); ++index) {
        const uint16_t port = ATTACKED_PORTS[index];
        if (port >= startPort && port <= endPort) {
            return true;
        }
    }
    return false;
}

const Platform::UciSection* FindZoneSection(const Platform::UciPackage& firewallPackage, Base::TextView zoneName)
{
    for (size_t index = 0; index < firewallPackage.sectionCount; ++index) {
        const Platform::UciSection& section = firewallPackage.sections[index];
        if (section.type.Equals(Base::TextView::FromCString("zone")) &&
            Platform::FindUciValue(section, "name").Equals(zoneName)) {
            return &section;
        }
    }
    return nullptr;
}

bool IsTruthyUciValue(Base::TextView value)
{
    return value.EqualsIgnoreCase(Base::TextView::FromCString("1")) ||
           value.EqualsIgnoreCase(Base::TextView::FromCString("yes")) ||
           value.EqualsIgnoreCase(Base::TextView::FromCString("on")) ||
           value.EqualsIgnoreCase(Base::TextView::FromCString("true")) ||
           value.EqualsIgnoreCase(Base::TextView::FromCString("enabled"));
}

bool HasSeveralValues(const Platform::UciSection& section, const char* optionName)
{
    const Base::TextView targetName = Base::TextView::FromCString(optionName);
    for (size_t optIndex = 0; optIndex < section.optionCount; ++optIndex) {
        const Platform::UciOption& opt = section.options[optIndex];
        if (opt.name.Equals(targetName) && opt.valueCount > 1) {
            return true;
        }
    }
    return false;
}

bool IsWanZone(const Platform::UciPackage& firewallPackage, Base::TextView zoneName)
{
    if (zoneName.Equals(Base::TextView::FromCString("*")) ||
        zoneName.Equals(Base::TextView::FromCString("wan"))) {
        return true;
    }
    const Platform::UciSection* zone = FindZoneSection(firewallPackage, zoneName);
    if (zone == nullptr) {
        return false;
    }
    if (IsTruthyUciValue(Platform::FindUciValue(*zone, "masq"))) {
        return true;
    }
    for (size_t optIndex = 0; optIndex < zone->optionCount; ++optIndex) {
        const Platform::UciOption& opt = zone->options[optIndex];
        if (!opt.name.Equals(Base::TextView::FromCString("network"))) {
            continue;
        }
        for (size_t valIndex = 0; valIndex < opt.valueCount; ++valIndex) {
            const Base::TextView val = opt.values[valIndex];
            size_t pos = 0;
            while (pos < val.length) {
                while (pos < val.length && val.data[pos] == ' ') {
                    ++pos;
                }
                const size_t start = pos;
                while (pos < val.length && val.data[pos] != ' ') {
                    ++pos;
                }
                if (pos > start && val.Slice(start, pos - start).StartsWith(Base::TextView::FromCString("wan"))) {
                    return true;
                }
            }
        }
    }
    return false;
}

bool IsEntryNameUsed(const Platform::UciPackage& firewallPackage, Base::TextView entryName)
{
    for (size_t index = 0; index < firewallPackage.sectionCount; ++index) {
        const Platform::UciSection& section = firewallPackage.sections[index];
        if (Platform::FindUciValue(section, "name").Equals(entryName)) {
            return true;
        }
    }
    return false;
}

Base::Status AddWarningIfNew(Base::Array<Base::TextView>& warnings, const char* text)
{
    const Base::TextView view = Base::TextView::FromCString(text);
    for (size_t index = 0; index < warnings.Count(); ++index) {
        if (warnings.At(index).Equals(view)) {
            return Base::Status::Ok();
        }
    }
    return warnings.Push(view);
}

Base::Status Handle(Tools::ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    return Tools::FirewallConfig::ChangeFirewall(context, arguments, nullptr, result);
}

}

namespace Tools::FirewallConfig {

Base::Status ChangeFirewall(
    ToolContext& context,
    const Json::JsonValue& arguments,
    const ConfigChangeEnvironment* environment,
    Json::JsonWriter& result)
{
    ToolArguments toolArgs(context.arena, arguments);
    Base::Status status = toolArgs.AllowOnly(ALLOWED_ARGUMENTS, sizeof(ALLOWED_ARGUMENTS) / sizeof(ALLOWED_ARGUMENTS[0]));
    if (!status.IsOk()) {
        return status;
    }

    size_t operationIndex = 5;
    status = toolArgs.ReadChoice("operation", OPERATIONS, sizeof(OPERATIONS) / sizeof(OPERATIONS[0]), operationIndex);
    if (!status.IsOk()) {
        return status;
    }
    if (operationIndex >= sizeof(OPERATIONS) / sizeof(OPERATIONS[0])) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "operation: required");
    }

    int rollbackSeconds = 60;
    Base::TextView confirmCode{nullptr, 0};
    status = ReadConfigChangeArguments(toolArgs, rollbackSeconds, confirmCode);
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView entryName{nullptr, 0};
    status = toolArgs.ReadText("name", 64, entryName);
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView srcZone{nullptr, 0};
    status = toolArgs.ReadText("src", 64, srcZone);
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView destZone{nullptr, 0};
    status = toolArgs.ReadText("dest", 64, destZone);
    if (!status.IsOk()) {
        return status;
    }

    size_t protoIndex = 5;
    status = toolArgs.ReadChoice("proto", PROTOS, sizeof(PROTOS) / sizeof(PROTOS[0]), protoIndex);
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView srcIp{nullptr, 0};
    status = toolArgs.ReadText("src_ip", 64, srcIp);
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView destIp{nullptr, 0};
    status = toolArgs.ReadText("dest_ip", 64, destIp);
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView destPort{nullptr, 0};
    status = toolArgs.ReadText("dest_port", 32, destPort);
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView srcDport{nullptr, 0};
    status = toolArgs.ReadText("src_dport", 32, srcDport);
    if (!status.IsOk()) {
        return status;
    }

    size_t targetIndex = 3;
    status = toolArgs.ReadChoice("target", TARGETS, sizeof(TARGETS) / sizeof(TARGETS[0]), targetIndex);
    if (!status.IsOk()) {
        return status;
    }

    size_t familyIndex = 2;
    status = toolArgs.ReadChoice("family", FAMILIES, sizeof(FAMILIES) / sizeof(FAMILIES[0]), familyIndex);
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView sectionName{nullptr, 0};
    status = toolArgs.ReadText("section", 64, sectionName);
    if (!status.IsOk()) {
        return status;
    }

    Policy::ToolGuard* guard = nullptr;
    status = Tools::RequireGuard(context, guard);
    if (!status.IsOk()) {
        return status;
    }

    Base::Arena localArena(LOCAL_ARENA_CHUNK_BYTES, LOCAL_ARENA_MAX_BYTES);
    const Platform::UciDirectories directories =
        (environment != nullptr && environment->directories != nullptr)
        ? *environment->directories
        : Platform::SYSTEM_UCI_DIRECTORIES;

    Platform::UciPackage firewallPackage{};
    status = Platform::ReadUciPackage(localArena, directories, Base::TextView::FromCString("firewall"), true, firewallPackage);
    if (!status.IsOk()) {
        return status;
    }

    Base::Array<Platform::UciEdit> edits(localArena);
    Base::Array<Base::TextView> warnings(localArena);

    if (operationIndex == 0) {
        if (entryName.length == 0) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "name: required");
        }
        if (!IsValidEntryName(entryName)) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "name: invalid characters");
        }
        if (IsEntryNameUsed(firewallPackage, entryName)) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "name: already used");
        }
        if (srcZone.length == 0) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "src: required");
        }
        if (!srcZone.Equals(Base::TextView::FromCString("*")) && FindZoneSection(firewallPackage, srcZone) == nullptr) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "src: unknown firewall zone");
        }
        if (destZone.length > 0 && !destZone.Equals(Base::TextView::FromCString("*")) &&
            FindZoneSection(firewallPackage, destZone) == nullptr) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "dest: unknown firewall zone");
        }
        if (protoIndex >= sizeof(PROTOS) / sizeof(PROTOS[0])) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "proto: required");
        }
        if (targetIndex >= sizeof(TARGETS) / sizeof(TARGETS[0])) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "target: required");
        }
        if (srcIp.length > 0 && !IsValidAddressOrPrefix(srcIp)) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "src_ip: invalid address or prefix");
        }
        if (destIp.length > 0 && !IsValidAddressOrPrefix(destIp)) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "dest_ip: invalid address or prefix");
        }
        uint16_t startPort = 0;
        uint16_t endPort = 0;
        if (destPort.length > 0) {
            if (protoIndex > 2) {
                return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "dest_port: only valid for tcp, udp or tcpudp");
            }
            if (!ParsePortRange(destPort, startPort, endPort)) {
                return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "dest_port: invalid port or range");
            }
        }

        Platform::UciOption* options = static_cast<Platform::UciOption*>(
            localArena.Allocate(8 * sizeof(Platform::UciOption), alignof(Platform::UciOption)));
        Base::TextView* singleValues = static_cast<Base::TextView*>(
            localArena.Allocate(8 * sizeof(Base::TextView), alignof(Base::TextView)));
        Base::TextView* protoValues = static_cast<Base::TextView*>(
            localArena.Allocate(2 * sizeof(Base::TextView), alignof(Base::TextView)));
        if (options == nullptr || singleValues == nullptr || protoValues == nullptr) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
        }
        size_t optionCount = 0;

        singleValues[optionCount] = entryName;
        options[optionCount] = Platform::UciOption{Base::TextView::FromCString("name"), &singleValues[optionCount], 1, false};
        ++optionCount;

        singleValues[optionCount] = srcZone;
        options[optionCount] = Platform::UciOption{Base::TextView::FromCString("src"), &singleValues[optionCount], 1, false};
        ++optionCount;

        if (destZone.length > 0) {
            singleValues[optionCount] = destZone;
            options[optionCount] = Platform::UciOption{Base::TextView::FromCString("dest"), &singleValues[optionCount], 1, false};
            ++optionCount;
        }

        if (protoIndex == 2) {
            protoValues[0] = Base::TextView::FromCString("tcp");
            protoValues[1] = Base::TextView::FromCString("udp");
            options[optionCount] = Platform::UciOption{Base::TextView::FromCString("proto"), protoValues, 2, true};
            ++optionCount;
        } else {
            singleValues[optionCount] = Base::TextView::FromCString(PROTOS[protoIndex]);
            options[optionCount] = Platform::UciOption{Base::TextView::FromCString("proto"), &singleValues[optionCount], 1, false};
            ++optionCount;
        }

        if (srcIp.length > 0) {
            singleValues[optionCount] = srcIp;
            options[optionCount] = Platform::UciOption{Base::TextView::FromCString("src_ip"), &singleValues[optionCount], 1, false};
            ++optionCount;
        }
        if (destIp.length > 0) {
            singleValues[optionCount] = destIp;
            options[optionCount] = Platform::UciOption{Base::TextView::FromCString("dest_ip"), &singleValues[optionCount], 1, false};
            ++optionCount;
        }
        if (destPort.length > 0) {
            singleValues[optionCount] = destPort;
            options[optionCount] = Platform::UciOption{Base::TextView::FromCString("dest_port"), &singleValues[optionCount], 1, false};
            ++optionCount;
        }

        singleValues[optionCount] = Base::TextView::FromCString(TARGETS[targetIndex]);
        options[optionCount] = Platform::UciOption{Base::TextView::FromCString("target"), &singleValues[optionCount], 1, false};
        ++optionCount;

        if (familyIndex < sizeof(FAMILIES) / sizeof(FAMILIES[0])) {
            singleValues[optionCount] = Base::TextView::FromCString(FAMILIES[familyIndex]);
            options[optionCount] = Platform::UciOption{Base::TextView::FromCString("family"), &singleValues[optionCount], 1, false};
            ++optionCount;
        }

        const bool srcIsWan = IsWanZone(firewallPackage, srcZone);
        if (targetIndex == 0 && srcIsWan) {
            status = AddWarningIfNew(warnings, "This opens the device or your network to the internet.");
            if (!status.IsOk()) {
                return status;
            }
            if (destPort.length == 0) {
                if (protoIndex != 3) {
                    status = AddWarningIfNew(warnings, "All ports are opened by this rule.");
                    if (!status.IsOk()) {
                        return status;
                    }
                }
            } else if (RangeContainsAttackedPort(startPort, endPort)) {
                status = AddWarningIfNew(warnings, "The opened ports include a commonly attacked service.");
                if (!status.IsOk()) {
                    return status;
                }
            }
        } else if ((targetIndex == 1 || targetIndex == 2) && !srcIsWan) {
            status = AddWarningIfNew(warnings, "This rule can block your own connection to the device.");
            if (!status.IsOk()) {
                return status;
            }
        }

        Platform::UciEdit edit{
            Platform::UciEditKind::ADD,
            Base::TextView::FromCString("firewall"),
            Base::TextView{nullptr, 0},
            Base::TextView::FromCString("rule"),
            options,
            optionCount
        };
        status = edits.Push(edit);
        if (!status.IsOk()) {
            return status;
        }
    } else if (operationIndex == 1) {
        if (entryName.length == 0) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "name: required");
        }
        if (!IsValidEntryName(entryName)) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "name: invalid characters");
        }
        if (IsEntryNameUsed(firewallPackage, entryName)) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "name: already used");
        }
        if (srcZone.length == 0) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "src: required");
        }
        if (FindZoneSection(firewallPackage, srcZone) == nullptr) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "src: unknown firewall zone");
        }
        if (protoIndex > 2) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "proto: must be tcp, udp or tcpudp");
        }
        if (srcDport.length == 0) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "src_dport: required");
        }
        uint16_t startPort = 0;
        uint16_t endPort = 0;
        if (!ParsePortRange(srcDport, startPort, endPort)) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "src_dport: invalid port or range");
        }
        if (destZone.length == 0) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "dest: required");
        }
        if (FindZoneSection(firewallPackage, destZone) == nullptr) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "dest: unknown firewall zone");
        }
        if (destIp.length == 0) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "dest_ip: required");
        }
        if (!Platform::IsIpv4Address(destIp)) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "dest_ip: invalid IPv4 address");
        }
        if (destPort.length > 0) {
            uint16_t destStart = 0;
            uint16_t destEnd = 0;
            if (!ParsePortRange(destPort, destStart, destEnd)) {
                return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "dest_port: invalid port or range");
            }
        }

        Platform::UciOption* options = static_cast<Platform::UciOption*>(
            localArena.Allocate(8 * sizeof(Platform::UciOption), alignof(Platform::UciOption)));
        Base::TextView* singleValues = static_cast<Base::TextView*>(
            localArena.Allocate(8 * sizeof(Base::TextView), alignof(Base::TextView)));
        Base::TextView* protoValues = static_cast<Base::TextView*>(
            localArena.Allocate(2 * sizeof(Base::TextView), alignof(Base::TextView)));
        if (options == nullptr || singleValues == nullptr || protoValues == nullptr) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
        }
        size_t optionCount = 0;

        singleValues[optionCount] = entryName;
        options[optionCount] = Platform::UciOption{Base::TextView::FromCString("name"), &singleValues[optionCount], 1, false};
        ++optionCount;

        singleValues[optionCount] = srcZone;
        options[optionCount] = Platform::UciOption{Base::TextView::FromCString("src"), &singleValues[optionCount], 1, false};
        ++optionCount;

        if (protoIndex == 2) {
            protoValues[0] = Base::TextView::FromCString("tcp");
            protoValues[1] = Base::TextView::FromCString("udp");
            options[optionCount] = Platform::UciOption{Base::TextView::FromCString("proto"), protoValues, 2, true};
            ++optionCount;
        } else {
            singleValues[optionCount] = Base::TextView::FromCString(PROTOS[protoIndex]);
            options[optionCount] = Platform::UciOption{Base::TextView::FromCString("proto"), &singleValues[optionCount], 1, false};
            ++optionCount;
        }

        singleValues[optionCount] = srcDport;
        options[optionCount] = Platform::UciOption{Base::TextView::FromCString("src_dport"), &singleValues[optionCount], 1, false};
        ++optionCount;

        singleValues[optionCount] = destZone;
        options[optionCount] = Platform::UciOption{Base::TextView::FromCString("dest"), &singleValues[optionCount], 1, false};
        ++optionCount;

        singleValues[optionCount] = destIp;
        options[optionCount] = Platform::UciOption{Base::TextView::FromCString("dest_ip"), &singleValues[optionCount], 1, false};
        ++optionCount;

        if (destPort.length > 0) {
            singleValues[optionCount] = destPort;
            options[optionCount] = Platform::UciOption{Base::TextView::FromCString("dest_port"), &singleValues[optionCount], 1, false};
            ++optionCount;
        }

        singleValues[optionCount] = Base::TextView::FromCString("DNAT");
        options[optionCount] = Platform::UciOption{Base::TextView::FromCString("target"), &singleValues[optionCount], 1, false};
        ++optionCount;

        if (IsWanZone(firewallPackage, srcZone)) {
            status = AddWarningIfNew(warnings, "This opens the device or your network to the internet.");
            if (!status.IsOk()) {
                return status;
            }
            if (RangeContainsAttackedPort(startPort, endPort)) {
                status = AddWarningIfNew(warnings, "The opened ports include a commonly attacked service.");
                if (!status.IsOk()) {
                    return status;
                }
            }
        }

        Platform::UciEdit edit{
            Platform::UciEditKind::ADD,
            Base::TextView::FromCString("firewall"),
            Base::TextView{nullptr, 0},
            Base::TextView::FromCString("redirect"),
            options,
            optionCount
        };
        status = edits.Push(edit);
        if (!status.IsOk()) {
            return status;
        }
    } else {
        if (sectionName.length == 0) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "section: required");
        }
        const Platform::UciSection* targetSection = nullptr;
        for (size_t index = 0; index < firewallPackage.sectionCount; ++index) {
            const Platform::UciSection& sec = firewallPackage.sections[index];
            if (sec.name.Equals(sectionName)) {
                targetSection = &sec;
                break;
            }
        }
        if (targetSection == nullptr) {
            return Base::Status::Fail(Base::StatusCode::NOT_FOUND, "section: not found");
        }
        const bool isRule = targetSection->type.Equals(Base::TextView::FromCString("rule"));
        const bool isRedirect = targetSection->type.Equals(Base::TextView::FromCString("redirect"));
        if (!isRule && !isRedirect) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "only rules and port forwards can be changed");
        }

        if (operationIndex == 2 || operationIndex == 3) {
            Platform::UciOption* option = static_cast<Platform::UciOption*>(
                localArena.Allocate(sizeof(Platform::UciOption), alignof(Platform::UciOption)));
            Base::TextView* value = static_cast<Base::TextView*>(
                localArena.Allocate(sizeof(Base::TextView), alignof(Base::TextView)));
            if (option == nullptr || value == nullptr) {
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
            }
            *value = Base::TextView::FromCString(operationIndex == 2 ? "1" : "0");
            *option = Platform::UciOption{Base::TextView::FromCString("enabled"), value, 1, false};

            if (operationIndex == 2) {
                const bool isAccept = isRedirect ||
                    Platform::FindUciValue(*targetSection, "target").EqualsIgnoreCase(Base::TextView::FromCString("ACCEPT"));
                const Base::TextView secSrc = Platform::FindUciValue(*targetSection, "src");
                if (isAccept && IsWanZone(firewallPackage, secSrc)) {
                    status = AddWarningIfNew(warnings, "This opens the device or your network to the internet.");
                    if (!status.IsOk()) {
                        return status;
                    }
                    const char* portOptionName = isRedirect ? "src_dport" : "dest_port";
                    const Base::TextView portText = Platform::FindUciValue(*targetSection, portOptionName);
                    if (HasSeveralValues(*targetSection, portOptionName)) {
                        status = AddWarningIfNew(warnings, "The opened ports include a commonly attacked service.");
                        if (!status.IsOk()) {
                            return status;
                        }
                    } else if (portText.length == 0) {
                        const bool isIcmp = isRule &&
                            Platform::FindUciValue(*targetSection, "proto").EqualsIgnoreCase(Base::TextView::FromCString("icmp"));
                        if (!isIcmp) {
                            status = AddWarningIfNew(warnings, "All ports are opened by this rule.");
                            if (!status.IsOk()) {
                                return status;
                            }
                        }
                    } else {
                        uint16_t startPort = 0;
                        uint16_t endPort = 0;
                        if (!ParsePortRange(portText, startPort, endPort) || RangeContainsAttackedPort(startPort, endPort)) {
                            status = AddWarningIfNew(warnings, "The opened ports include a commonly attacked service.");
                            if (!status.IsOk()) {
                                return status;
                            }
                        }
                    }
                }
            } else {
                status = AddWarningIfNew(warnings, "Traffic allowed by this entry will be blocked after the change.");
                if (!status.IsOk()) {
                    return status;
                }
            }

            Platform::UciEdit edit{
                Platform::UciEditKind::SET,
                Base::TextView::FromCString("firewall"),
                targetSection->name,
                Base::TextView{nullptr, 0},
                option,
                1
            };
            status = edits.Push(edit);
            if (!status.IsOk()) {
                return status;
            }
        } else {
            status = AddWarningIfNew(warnings, "Traffic allowed by this entry will be blocked after the change.");
            if (!status.IsOk()) {
                return status;
            }
            Platform::UciEdit edit{
                Platform::UciEditKind::REMOVE,
                Base::TextView::FromCString("firewall"),
                targetSection->name,
                Base::TextView{nullptr, 0},
                nullptr,
                0
            };
            status = edits.Push(edit);
            if (!status.IsOk()) {
                return status;
            }
        }
    }

    ConfigChangeRequest request{
        "firewall_config",
        &edits,
        &warnings,
        rollbackSeconds,
        confirmCode,
        environment
    };
    return RunConfigChange(context, request, result);
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "firewall_config",
    "Change firewall settings",
    "Add, change or remove one firewall rule or port forward, with preview, confirm code and automatic rollback. Opening a port to the internet is flagged with a separate warning.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"operation\"],\"properties\":{\"operation\":{\"type\":\"string\",\"enum\":[\"rule_add\",\"redirect_add\",\"enable\",\"disable\",\"remove\"],\"description\":\"Operation to perform.\"},\"name\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":64,\"description\":\"Rule or port forward name.\"},\"src\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":64,\"description\":\"Source zone name or *.\"},\"dest\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":64,\"description\":\"Destination zone name or *.\"},\"proto\":{\"type\":\"string\",\"enum\":[\"tcp\",\"udp\",\"tcpudp\",\"icmp\",\"all\"],\"description\":\"Protocol.\"},\"src_ip\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":64,\"description\":\"Source IP address or prefix.\"},\"dest_ip\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":64,\"description\":\"Destination IP address or prefix.\"},\"dest_port\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":32,\"description\":\"Destination port or range.\"},\"src_dport\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":32,\"description\":\"External port or range for port forward.\"},\"target\":{\"type\":\"string\",\"enum\":[\"ACCEPT\",\"REJECT\",\"DROP\"],\"description\":\"Rule action.\"},\"family\":{\"type\":\"string\",\"enum\":[\"ipv4\",\"ipv6\"],\"description\":\"Address family.\"},\"section\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":64,\"description\":\"Existing rule or redirect section name.\"},\"rollback_seconds\":{\"type\":\"integer\",\"minimum\":30,\"maximum\":600,\"default\":60,\"description\":\"Seconds before automatic rollback.\"},\"confirm_code\":{\"type\":\"string\",\"maxLength\":10,\"description\":\"Confirmation code from preview.\"}}}",
    RiskLevel::DANGEROUS,
    IsConfigChangeAvailable,
    Handle
};

}
