// 工具 dhcp_config：修改接口 DHCP 地址池或管理静态租约，支持预览、确认码与自动回滚。
// SPDX-License-Identifier: GPL-3.0-only

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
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

namespace Tools::DhcpConfig {

Base::Status ChangeDhcp(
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
    "interface",
    "start",
    "limit",
    "leasetime",
    "ignore",
    "name",
    "mac",
    "ip",
    "rollback_seconds",
    "confirm_code"
};

const char* const OPERATIONS[] = {
    "pool",
    "lease_set",
    "lease_remove"
};

bool IsAsciiAlphaNum(char ch)
{
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9');
}

bool IsValidHostname(Base::TextView name)
{
    if (name.length < 1 || name.length > 63 || name.data == nullptr) {
        return false;
    }
    if (name.data[0] == '-' || name.data[name.length - 1] == '-') {
        return false;
    }
    for (size_t index = 0; index < name.length; ++index) {
        const char ch = name.data[index];
        if (!IsAsciiAlphaNum(ch) && ch != '-') {
            return false;
        }
    }
    return true;
}

int HexValue(char ch)
{
    if (ch >= '0' && ch <= '9') {
        return static_cast<int>(ch - '0');
    }
    if (ch >= 'a' && ch <= 'f') {
        return static_cast<int>(ch - 'a') + 10;
    }
    if (ch >= 'A' && ch <= 'F') {
        return static_cast<int>(ch - 'A') + 10;
    }
    return -1;
}

bool IsValidUnicastMac(Base::TextView mac)
{
    if (mac.length != 17 || mac.data == nullptr) {
        return false;
    }
    for (size_t index = 0; index < 17; ++index) {
        if ((index % 3) == 2) {
            if (mac.data[index] != ':') {
                return false;
            }
        } else {
            if (HexValue(mac.data[index]) < 0) {
                return false;
            }
        }
    }
    const int highNibble = HexValue(mac.data[0]);
    const int lowNibble = HexValue(mac.data[1]);
    if (highNibble < 0 || lowNibble < 0) {
        return false;
    }
    const int firstByte = (highNibble << 4) | lowNibble;
    return (firstByte & 1) == 0;
}

bool IsValidLeaseTime(Base::TextView leasetime)
{
    if (leasetime.length == 0 || leasetime.data == nullptr) {
        return false;
    }
    if (leasetime.Equals(Base::TextView::FromCString("infinite"))) {
        return true;
    }
    if (leasetime.length < 2) {
        return false;
    }
    const char unit = leasetime.data[leasetime.length - 1];
    if (unit != 'm' && unit != 'h' && unit != 'd') {
        return false;
    }
    for (size_t index = 0; index < leasetime.length - 1; ++index) {
        const char ch = leasetime.data[index];
        if (ch < '0' || ch > '9') {
            return false;
        }
    }
    return true;
}

bool HasMacAddress(const Platform::UciSection& section, Base::TextView macAddress)
{
    for (size_t optIndex = 0; optIndex < section.optionCount; ++optIndex) {
        const Platform::UciOption& opt = section.options[optIndex];
        if (!opt.name.Equals(Base::TextView::FromCString("mac"))) {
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
                if (pos > start && val.Slice(start, pos - start).EqualsIgnoreCase(macAddress)) {
                    return true;
                }
            }
        }
    }
    return false;
}

Base::TextView FormatInt64(Base::Arena& arena, int64_t value)
{
    Base::TextBuffer buffer(arena, 32);
    if (!buffer.AppendInt64(value).IsOk()) {
        return Base::TextView{nullptr, 0};
    }
    return buffer.View();
}

Base::Status Handle(Tools::ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    return Tools::DhcpConfig::ChangeDhcp(context, arguments, nullptr, result);
}

}

namespace Tools::DhcpConfig {

Base::Status ChangeDhcp(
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

    size_t operationIndex = 3;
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

    Base::TextView interfaceName{nullptr, 0};
    status = toolArgs.ReadText("interface", 64, interfaceName);
    if (!status.IsOk()) {
        return status;
    }

    int64_t startValue = -1;
    status = toolArgs.ReadInt64("start", 1, 65534, startValue);
    if (!status.IsOk()) {
        return status;
    }

    int64_t limitValue = -1;
    status = toolArgs.ReadInt64("limit", 1, 65534, limitValue);
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView leasetime{nullptr, 0};
    status = toolArgs.ReadText("leasetime", 32, leasetime);
    if (!status.IsOk()) {
        return status;
    }

    bool ignoreValue = false;
    status = toolArgs.ReadBool("ignore", ignoreValue);
    if (!status.IsOk()) {
        return status;
    }
    Json::JsonValue ignoreMember;
    const bool hasIgnore = arguments.FindMember("ignore", ignoreMember) && ignoreMember.Type() != Json::JsonType::NONE;

    Base::TextView leaseName{nullptr, 0};
    status = toolArgs.ReadText("name", 63, leaseName);
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView macAddress{nullptr, 0};
    status = toolArgs.ReadText("mac", 17, macAddress);
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView ipAddress{nullptr, 0};
    status = toolArgs.ReadText("ip", 15, ipAddress);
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

    Platform::UciPackage dhcpPackage{};
    status = Platform::ReadUciPackage(localArena, directories, Base::TextView::FromCString("dhcp"), true, dhcpPackage);
    if (!status.IsOk()) {
        return status;
    }

    Base::Array<Platform::UciEdit> edits(localArena);
    Base::Array<Base::TextView> warnings(localArena);

    if (operationIndex == 0) {
        if (interfaceName.length == 0) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "interface: required");
        }
        if (startValue < 0 && limitValue < 0 && leasetime.length == 0 && !hasIgnore) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "pool: at least one setting is required");
        }
        if (leasetime.length > 0 && !IsValidLeaseTime(leasetime)) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "leasetime: invalid duration");
        }

        const Platform::UciSection* matchedSection = nullptr;
        for (size_t index = 0; index < dhcpPackage.sectionCount; ++index) {
            const Platform::UciSection& section = dhcpPackage.sections[index];
            if (section.type.Equals(Base::TextView::FromCString("dhcp")) &&
                Platform::FindUciValue(section, "interface").Equals(interfaceName)) {
                matchedSection = &section;
                break;
            }
        }
        if (matchedSection == nullptr) {
            return Base::Status::Fail(Base::StatusCode::NOT_FOUND, "dhcp: interface pool not found");
        }

        Platform::UciOption* options = static_cast<Platform::UciOption*>(
            localArena.Allocate(4 * sizeof(Platform::UciOption), alignof(Platform::UciOption)));
        if (options == nullptr) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
        }
        size_t optionCount = 0;

        if (startValue >= 0) {
            Base::TextView* valPtr = static_cast<Base::TextView*>(
                localArena.Allocate(sizeof(Base::TextView), alignof(Base::TextView)));
            if (valPtr == nullptr) {
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
            }
            *valPtr = FormatInt64(localArena, startValue);
            if (valPtr->data == nullptr) {
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
            }
            options[optionCount++] = Platform::UciOption{Base::TextView::FromCString("start"), valPtr, 1, false};
        }

        if (limitValue >= 0) {
            Base::TextView* valPtr = static_cast<Base::TextView*>(
                localArena.Allocate(sizeof(Base::TextView), alignof(Base::TextView)));
            if (valPtr == nullptr) {
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
            }
            *valPtr = FormatInt64(localArena, limitValue);
            if (valPtr->data == nullptr) {
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
            }
            options[optionCount++] = Platform::UciOption{Base::TextView::FromCString("limit"), valPtr, 1, false};
        }

        if (leasetime.length > 0) {
            Base::TextView* valPtr = static_cast<Base::TextView*>(
                localArena.Allocate(sizeof(Base::TextView), alignof(Base::TextView)));
            if (valPtr == nullptr) {
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
            }
            *valPtr = leasetime;
            options[optionCount++] = Platform::UciOption{Base::TextView::FromCString("leasetime"), valPtr, 1, false};
        }

        if (hasIgnore) {
            Base::TextView* valPtr = static_cast<Base::TextView*>(
                localArena.Allocate(sizeof(Base::TextView), alignof(Base::TextView)));
            if (valPtr == nullptr) {
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
            }
            *valPtr = Base::TextView::FromCString(ignoreValue ? "1" : "0");
            options[optionCount++] = Platform::UciOption{Base::TextView::FromCString("ignore"), valPtr, 1, false};
            if (ignoreValue) {
                status = warnings.Push(Base::TextView::FromCString(
                    "Devices on this interface will no longer get an address from this router."));
                if (!status.IsOk()) {
                    return status;
                }
            }
        }

        Platform::UciEdit edit{
            Platform::UciEditKind::SET,
            Base::TextView::FromCString("dhcp"),
            matchedSection->name,
            Base::TextView{nullptr, 0},
            options,
            optionCount
        };
        status = edits.Push(edit);
        if (!status.IsOk()) {
            return status;
        }
    } else if (operationIndex == 1) {
        if (leaseName.length == 0) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "name: required");
        }
        if (!IsValidHostname(leaseName)) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "name: invalid hostname");
        }
        if (macAddress.length == 0) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "mac: required");
        }
        if (!IsValidUnicastMac(macAddress)) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "mac: invalid unicast MAC address");
        }
        if (ipAddress.length == 0) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "ip: required");
        }
        if (!Platform::IsIpv4Address(ipAddress)) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "ip: invalid IPv4 address");
        }
        if (leasetime.length > 0 && !IsValidLeaseTime(leasetime)) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "leasetime: invalid duration");
        }

        const Platform::UciSection* matchedSection = nullptr;
        size_t matchCount = 0;
        for (size_t index = 0; index < dhcpPackage.sectionCount; ++index) {
            const Platform::UciSection& section = dhcpPackage.sections[index];
            if (!section.type.Equals(Base::TextView::FromCString("host"))) {
                continue;
            }
            if (Platform::FindUciValue(section, "name").Equals(leaseName)) {
                matchedSection = &section;
                ++matchCount;
            }
        }
        if (matchCount > 1) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "name: multiple leases match");
        }

        for (size_t index = 0; index < dhcpPackage.sectionCount; ++index) {
            const Platform::UciSection& section = dhcpPackage.sections[index];
            if (!section.type.Equals(Base::TextView::FromCString("host")) || &section == matchedSection) {
                continue;
            }
            if (HasMacAddress(section, macAddress)) {
                return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "mac: already used by another lease");
            }
            if (Platform::FindUciValue(section, "ip").Equals(ipAddress)) {
                return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "ip: already used by another lease");
            }
        }

        Platform::UciOption* options = static_cast<Platform::UciOption*>(
            localArena.Allocate(4 * sizeof(Platform::UciOption), alignof(Platform::UciOption)));
        Base::TextView* values = static_cast<Base::TextView*>(
            localArena.Allocate(4 * sizeof(Base::TextView), alignof(Base::TextView)));
        if (options == nullptr || values == nullptr) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
        }
        size_t optionCount = 0;

        if (matchedSection == nullptr) {
            values[optionCount] = leaseName;
            options[optionCount] = Platform::UciOption{Base::TextView::FromCString("name"), &values[optionCount], 1, false};
            ++optionCount;
        }

        values[optionCount] = macAddress;
        options[optionCount] = Platform::UciOption{Base::TextView::FromCString("mac"), &values[optionCount], 1, false};
        ++optionCount;

        values[optionCount] = ipAddress;
        options[optionCount] = Platform::UciOption{Base::TextView::FromCString("ip"), &values[optionCount], 1, false};
        ++optionCount;

        if (leasetime.length > 0) {
            values[optionCount] = leasetime;
            options[optionCount] = Platform::UciOption{Base::TextView::FromCString("leasetime"), &values[optionCount], 1, false};
            ++optionCount;
        }

        Platform::UciEdit edit{
            matchedSection != nullptr ? Platform::UciEditKind::SET : Platform::UciEditKind::ADD,
            Base::TextView::FromCString("dhcp"),
            matchedSection != nullptr ? matchedSection->name : Base::TextView{nullptr, 0},
            matchedSection != nullptr ? Base::TextView{nullptr, 0} : Base::TextView::FromCString("host"),
            options,
            optionCount
        };
        status = edits.Push(edit);
        if (!status.IsOk()) {
            return status;
        }
    } else {
        if (leaseName.length == 0) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "name: required");
        }

        const Platform::UciSection* matchedSection = nullptr;
        size_t matchCount = 0;
        for (size_t index = 0; index < dhcpPackage.sectionCount; ++index) {
            const Platform::UciSection& section = dhcpPackage.sections[index];
            if (section.type.Equals(Base::TextView::FromCString("host")) &&
                Platform::FindUciValue(section, "name").Equals(leaseName)) {
                matchedSection = &section;
                ++matchCount;
            }
        }
        if (matchCount == 0) {
            return Base::Status::Fail(Base::StatusCode::NOT_FOUND, "name: lease not found");
        }
        if (matchCount > 1) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "name: multiple leases match");
        }

        Platform::UciEdit edit{
            Platform::UciEditKind::REMOVE,
            Base::TextView::FromCString("dhcp"),
            matchedSection->name,
            Base::TextView{nullptr, 0},
            nullptr,
            0
        };
        status = edits.Push(edit);
        if (!status.IsOk()) {
            return status;
        }
    }

    ConfigChangeRequest request{
        "dhcp_config",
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
    "dhcp_config",
    "Change DHCP settings",
    "Change the DHCP pool of an interface, or add, change or remove a static lease, with preview, confirm code and automatic rollback.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"operation\"],\"properties\":{\"operation\":{\"type\":\"string\",\"enum\":[\"pool\",\"lease_set\",\"lease_remove\"],\"description\":\"Operation to perform.\"},\"interface\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":64,\"description\":\"Interface name for pool operation.\"},\"start\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":65534,\"description\":\"Starting IP offset for DHCP pool.\"},\"limit\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":65534,\"description\":\"Maximum number of leased addresses.\"},\"leasetime\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":32,\"description\":\"Lease duration such as 12h, 30m, 7d or infinite.\"},\"ignore\":{\"type\":\"boolean\",\"description\":\"Disable DHCP server on this interface.\"},\"name\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":63,\"description\":\"Hostname for static lease.\"},\"mac\":{\"type\":\"string\",\"minLength\":17,\"maxLength\":17,\"description\":\"Unicast MAC address (aa:bb:cc:dd:ee:ff).\"},\"ip\":{\"type\":\"string\",\"minLength\":7,\"maxLength\":15,\"description\":\"IPv4 address for static lease.\"},\"rollback_seconds\":{\"type\":\"integer\",\"minimum\":30,\"maximum\":600,\"default\":60,\"description\":\"Seconds before automatic rollback.\"},\"confirm_code\":{\"type\":\"string\",\"maxLength\":10,\"description\":\"Confirmation code from preview.\"}}}",
    RiskLevel::DANGEROUS,
    IsConfigChangeAvailable,
    Handle
};

}
