// ddns_status 工具：读取动态域名服务的配置和 ddns-scripts 记录的状态，不返回账号、密码和更新地址。
// SPDX-License-Identifier: GPL-3.0-only
// 状态文件依据 OpenWrt packages 的 dynamic_dns_updater.sh：运行目录下 <节名>.ip 为登记的地址，
// <节名>.update 为上次成功更新时的系统运行秒数，<节名>.err 为传输程序的错误输出。

#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/UciStore.h"
#include "Policy/Redactor.h"
#include "System/FileReader.h"
#include "System/ProcFs.h"
#include "Tools/ToolSupport.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

namespace Tools::DdnsStatus {

namespace {
// 只用于判断期限是否已到
const int DEADLINE_PROBE_MS = 1;

const size_t MAX_SERVICES = 128;
const size_t TEXT_BYTES_LIMIT = 120000;
const size_t ARENA_CHUNK_BYTES = 65536;
const size_t ARENA_MAX_BYTES = 8388608;
const size_t STATE_FILE_LIMIT = 128;
const size_t PATH_LIMIT = 512;
// IPv6 地址文本的最大长度
const size_t MAX_ADDRESS_LENGTH = 45;

const char* const DDNS_CONFIG_PATH = "/etc/config/ddns";
const char* const DEFAULT_RUN_DIRECTORY = "/var/run/ddns";
const char* const DEADLINE_REACHED_MESSAGE = "deadline reached";
const char* const HIDDEN_TEXT = "***";

Base::TextView Text(const char* value)
{
    return Base::TextView::FromCString(value);
}

bool IsAvailable()
{
    return access(DDNS_CONFIG_PATH, F_OK) == 0;
}

// 运行目录取 global 节的 ddns_rundir，不是绝对路径时用默认值
const char* RunDirectory(Base::Arena& arena, const Platform::UciPackage& package)
{
    for (size_t index = 0; index < package.sectionCount; ++index) {
        const Platform::UciSection& section = package.sections[index];
        if (!section.name.Equals(Text("global"))) {
            continue;
        }
        const Base::TextView directory = Platform::FindUciValue(section, "ddns_rundir");
        if (directory.length > 1 && directory.data[0] == '/') {
            const char* copied = CopyCString(arena, directory);
            if (copied != nullptr) {
                return copied;
            }
        }
    }
    return DEFAULT_RUN_DIRECTORY;
}

// 拼出状态文件路径，过长时返回 false
bool StatePath(char (&path)[PATH_LIMIT], const char* directory, const char* section, const char* extension)
{
    const int written = snprintf(path, sizeof(path), "%s/%s.%s", directory, section, extension);
    return written >= 0 && static_cast<size_t>(written) < sizeof(path);
}

// 读取很短的状态文件，去掉两端空白；读不到时返回空文本
Base::TextView ReadState(Base::TextBuffer& buffer, const char* path)
{
    if (!System::ReadFile(path, buffer).IsOk()) {
        return Text("");
    }
    return buffer.View().Trim();
}

// 只接受 IP 地址会用到的字符，避免把别的内容带出来
bool IsIpText(Base::TextView value)
{
    if (value.length == 0 || value.length > MAX_ADDRESS_LENGTH) {
        return false;
    }
    for (size_t index = 0; index < value.length; ++index) {
        const char current = value.data[index];
        const bool isHex = (current >= '0' && current <= '9') || (current >= 'a' && current <= 'f') || (current >= 'A' && current <= 'F');
        if (!isHex && current != '.' && current != ':') {
            return false;
        }
    }
    return true;
}

// 写一个脱敏后的非空选项
void WriteOption(Base::Arena& arena, Json::JsonWriter& result, const char* key, const Platform::UciSection& section, const char* optionName, size_t& textBytes)
{
    const Base::TextView value = Platform::FindUciValue(section, optionName);
    if (value.length == 0) {
        return;
    }
    Base::TextView safe = Text("");
    if (!Policy::RedactText(arena, value, safe).IsOk()) {
        safe = Text(HIDDEN_TEXT);
    }
    result.Key(key);
    result.Text(safe);
    textBytes += safe.length;
}

// 写登记地址、距上次成功更新的秒数和是否有错误输出
void WriteRunState(Json::JsonWriter& result, const char* directory, const char* section, bool hasUptime, uint64_t uptimeSeconds)
{
    Base::Arena arena(STATE_FILE_LIMIT * 4, STATE_FILE_LIMIT * 16);
    char path[PATH_LIMIT];
    Base::TextBuffer addressBuffer(arena, STATE_FILE_LIMIT);
    if (StatePath(path, directory, section, "ip")) {
        const Base::TextView address = ReadState(addressBuffer, path);
        if (IsIpText(address)) {
            result.Key("registeredIp");
            result.Text(address);
        }
    }
    Base::TextBuffer updateBuffer(arena, STATE_FILE_LIMIT);
    uint64_t updatedAt = 0;
    if (hasUptime && StatePath(path, directory, section, "update") && ReadState(updateBuffer, path).ParseUint64(updatedAt)
        && updatedAt > 0 && updatedAt <= uptimeSeconds) {
        result.Key("secondsSinceUpdate");
        result.Uint64(uptimeSeconds - updatedAt);
    }
    // 错误输出可能含带账号的地址，只报告有没有
    struct stat errorStatus;
    if (StatePath(path, directory, section, "err") && stat(path, &errorStatus) == 0 && S_ISREG(errorStatus.st_mode)) {
        result.Key("hasErrorOutput");
        result.Bool(errorStatus.st_size > 0);
    }
}

Base::Status HandleDdnsStatus(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    const ToolArguments toolArguments(context.arena, arguments);
    const Base::Status status = toolArguments.AllowOnly(nullptr, 0);
    if (!status.IsOk()) {
        return status;
    }
    if (RemainingTimeoutMs(context.deadlineMs, DEADLINE_PROBE_MS) == 0) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, DEADLINE_REACHED_MESSAGE);
    }

    Base::Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    Platform::UciPackage package = {};
    const bool configRead = Platform::ReadUciPackage(arena, Platform::SYSTEM_UCI_DIRECTORIES, Text("ddns"), false, package).IsOk();
    int64_t uptimeMs = 0;
    const bool hasUptime = System::ReadUptimeMs(System::PROC_ROOT, uptimeMs).IsOk() && uptimeMs >= 0;
    const uint64_t uptimeSeconds = hasUptime ? static_cast<uint64_t>(uptimeMs) / 1000U : 0U;
    const char* directory = configRead ? RunDirectory(arena, package) : DEFAULT_RUN_DIRECTORY;

    result.BeginObject();
    result.Key("configReadable");
    result.Bool(configRead);
    result.Key("services");
    result.BeginArray();
    size_t total = 0;
    size_t written = 0;
    size_t textBytes = 0;
    bool isTruncated = false;
    const size_t sectionCount = configRead ? package.sectionCount : 0;
    for (size_t index = 0; index < sectionCount; ++index) {
        const Platform::UciSection& section = package.sections[index];
        if (!section.type.Equals(Text("service"))) {
            continue;
        }
        ++total;
        if (written >= MAX_SERVICES || textBytes >= TEXT_BYTES_LIMIT) {
            isTruncated = true;
            continue;
        }
        ++written;
        result.BeginObject();
        Base::TextView name = Text("");
        if (!Policy::RedactText(arena, section.name, name).IsOk()) {
            name = Text(HIDDEN_TEXT);
        }
        result.Key("name");
        result.Text(name);
        textBytes += name.length;
        result.Key("enabled");
        result.Bool(Platform::FindUciValue(section, "enabled").Equals(Text("1")));
        WriteOption(arena, result, "serviceName", section, "service_name", textBytes);
        WriteOption(arena, result, "lookupHost", section, "lookup_host", textBytes);
        WriteOption(arena, result, "domain", section, "domain", textBytes);
        WriteOption(arena, result, "interface", section, "interface", textBytes);
        // 节名只含字母、数字、'_'、'-' 时才用来拼路径
        const char* sectionName = Platform::IsValidUciName(section.name) ? CopyCString(arena, section.name) : nullptr;
        if (sectionName != nullptr) {
            WriteRunState(result, directory, sectionName, hasUptime, uptimeSeconds);
        }
        result.EndObject();
    }
    result.EndArray();
    result.Key("totalCount");
    result.Uint64(total);
    result.Key("truncated");
    result.Bool(isTruncated);
    WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "ddns_status",
    "Dynamic DNS status",
    "Read the configured dynamic DNS services with their domain, registered IP address and time since the last successful update. Account names, passwords and update URLs are never returned.",
    "{\"type\":\"object\",\"additionalProperties\":false}",
    RiskLevel::READ_ONLY,
    &IsAvailable,
    &HandleDdnsStatus,
};

}
