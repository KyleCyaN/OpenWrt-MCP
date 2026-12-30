// packet_capture 工具：使用 tcpdump 在单个接口上短时抓包并返回摘要，不返回包内容。
// SPDX-License-Identifier: GPL-3.0-only
#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Random.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/CaptureFilter.h"
#include "Policy/Redactor.h"
#include "Policy/ToolGuard.h"
#include "System/Clock.h"
#include "System/PcapFile.h"
#include "System/ProcessRunner.h"
#include "System/SafeWriter.h"
#include "System/StateFile.h"
#include "Tools/GuardSupport.h"
#include "Tools/ToolSupport.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

namespace Tools::PacketCapture {

Base::Status CapturePackets(
    ToolContext& context,
    const Json::JsonValue& arguments,
    const char* captureProgram,
    const char* interfaceDirectory,
    const char* captureDirectory,
    Json::JsonWriter& result);

namespace {

const char* const TCPDUMP_PATHS[] = {"/usr/sbin/tcpdump", "/usr/bin/tcpdump", nullptr};
const char* const CAPTURE_DIRECTORY = "/tmp/openwrt-mcp-capture";
const char* const INTERFACE_DIRECTORY = "/sys/class/net";
const char* const ALLOWED_ARGUMENTS[] = {
    "interface", "protocol", "host", "port", "seconds", "packets", "snapBytes", "includeSsh"
};

const size_t LOCAL_CHUNK_BYTES = 65536;
const size_t LOCAL_MAX_BYTES = 8388608;
const size_t MAX_CONVERSATIONS = 20;
const size_t MAX_KEPT_CAPTURES = 4;
const uint64_t EXTRA_FREE_BYTES = 8388608;

bool IsAvailable()
{
    return Tools::FindExecutable(TCPDUMP_PATHS) != nullptr;
}

bool IsValidInterfaceName(Base::TextView name)
{
    if (name.length < 1 || name.length > 15) {
        return false;
    }
    if (name.data[0] == '-' || name.data[0] == '.') {
        return false;
    }
    if (name.Equals(Base::TextView::FromCString("any"))) {
        return false;
    }
    for (size_t index = 0; index < name.length; ++index) {
        const char ch = name.data[index];
        const bool isAlphaNum = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9');
        const bool isAllowedPunct = (ch == '_' || ch == '-' || ch == '.' || ch == '@');
        if (!isAlphaNum && !isAllowedPunct) {
            return false;
        }
    }
    return true;
}

bool InterfaceExists(const char* interfaceDirectory, const char* interfaceName)
{
    if (interfaceDirectory == nullptr || interfaceName == nullptr) {
        return false;
    }
    char path[512];
    const int written = snprintf(path, sizeof(path), "%s/%s", interfaceDirectory, interfaceName);
    if (written < 0 || static_cast<size_t>(written) >= sizeof(path)) {
        return false;
    }
    struct stat info;
    return lstat(path, &info) == 0;
}

Base::Status PrepareCaptureDirectory(const char* directory)
{
    if (mkdir(directory, 0700) != 0 && errno != EEXIST) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "cannot create capture directory");
    }
    struct stat info;
    if (lstat(directory, &info) != 0) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "cannot inspect capture directory");
    }
    if (!S_ISDIR(info.st_mode)) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "capture path is not a directory");
    }
    if (info.st_uid != geteuid()) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "capture directory is not owned by current user");
    }
    if ((info.st_mode & 0022) != 0) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, "capture directory is writable by group or others");
    }
    return Base::Status::Ok();
}

bool IsHexChar(char ch)
{
    return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
}

bool IsDigitChar(char ch)
{
    return ch >= '0' && ch <= '9';
}

bool IsCaptureFileName(const char* name)
{
    // 格式: capture-YYYYMMDD-HHMMSS-xxxxxxxx.pcap (长度 37)
    if (name == nullptr || strlen(name) != 37) {
        return false;
    }
    if (strncmp(name, "capture-", 8) != 0) {
        return false;
    }
    for (size_t index = 8; index < 16; ++index) {
        if (!IsDigitChar(name[index])) {
            return false;
        }
    }
    if (name[16] != '-') {
        return false;
    }
    for (size_t index = 17; index < 23; ++index) {
        if (!IsDigitChar(name[index])) {
            return false;
        }
    }
    if (name[23] != '-') {
        return false;
    }
    for (size_t index = 24; index < 32; ++index) {
        if (!IsHexChar(name[index])) {
            return false;
        }
    }
    return strcmp(name + 32, ".pcap") == 0;
}

void PruneOldCaptures(Base::Arena& arena, const char* directory)
{
    DIR* dirHandle = opendir(directory);
    if (dirHandle == nullptr) {
        return;
    }

    Base::Array<const char*> names(arena);
    struct dirent* entry = nullptr;
    while ((entry = readdir(dirHandle)) != nullptr) {
        if (!IsCaptureFileName(entry->d_name)) {
            continue;
        }
        const char* copy = Tools::CopyCString(arena, Base::TextView::FromCString(entry->d_name));
        if (copy == nullptr) {
            break;
        }
        if (!names.Push(copy).IsOk()) {
            break;
        }
    }
    closedir(dirHandle);

    if (names.Count() <= MAX_KEPT_CAPTURES) {
        return;
    }

    // 简单冒泡降序排列，保留最新的 MAX_KEPT_CAPTURES 个
    for (size_t outer = 0; outer < names.Count(); ++outer) {
        for (size_t inner = outer + 1; inner < names.Count(); ++inner) {
            if (strcmp(names.At(outer), names.At(inner)) < 0) {
                const char* temp = names.At(outer);
                names.At(outer) = names.At(inner);
                names.At(inner) = temp;
            }
        }
    }

    for (size_t index = MAX_KEPT_CAPTURES; index < names.Count(); ++index) {
        char path[512];
        const int written = snprintf(path, sizeof(path), "%s/%s", directory, names.At(index));
        if (written > 0 && static_cast<size_t>(written) < sizeof(path)) {
            (void)unlink(path);
        }
    }
}

void ParseSshConnection(Base::TextView& excludeHost, uint16_t& excludePort, bool& sshExcluded)
{
    excludeHost = {nullptr, 0};
    excludePort = 0;
    sshExcluded = false;

    const char* envValue = getenv("SSH_CONNECTION");
    if (envValue == nullptr || envValue[0] == '\0') {
        return;
    }

    Base::TextView full = Base::TextView::FromCString(envValue).Trim();
    Base::TextView tokens[4];
    size_t tokenCount = 0;
    size_t position = 0;
    while (position < full.length && tokenCount < 4) {
        while (position < full.length && full.data[position] == ' ') {
            ++position;
        }
        if (position >= full.length) {
            break;
        }
        const size_t start = position;
        while (position < full.length && full.data[position] != ' ') {
            ++position;
        }
        tokens[tokenCount] = full.Slice(start, position - start);
        ++tokenCount;
    }

    if (tokenCount < 4) {
        return;
    }

    uint64_t parsedPort = 0;
    if (!tokens[3].ParseUint64(parsedPort) || parsedPort == 0 || parsedPort > 65535) {
        return;
    }

    Base::TextView hostToken = tokens[0];
    size_t percentPos = 0;
    if (hostToken.Find(Base::TextView::FromCString("%"), percentPos)) {
        hostToken = hostToken.Slice(0, percentPos);
    }
    if (hostToken.length == 0 || hostToken.length >= 64) {
        return;
    }
    char hostBuffer[64];
    memcpy(hostBuffer, hostToken.data, hostToken.length);
    hostBuffer[hostToken.length] = '\0';
    struct in_addr ipv4Address;
    struct in6_addr ipv6Address;
    if (inet_pton(AF_INET, hostBuffer, &ipv4Address) != 1 &&
        inet_pton(AF_INET6, hostBuffer, &ipv6Address) != 1) {
        return;
    }

    excludeHost = hostToken;
    excludePort = static_cast<uint16_t>(parsedPort);
    sshExcluded = true;
}

Base::Status CreateCaptureFile(Base::Arena& arena, const char* directory, const char*& outPath)
{
    time_t now = time(nullptr);
    struct tm localTime;
    if (localtime_r(&now, &localTime) == nullptr) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, "cannot read local time");
    }

    uint8_t randomBytes[4];
    const Base::Status randomStatus = Base::FillRandom(randomBytes, sizeof(randomBytes));
    if (!randomStatus.IsOk()) {
        return randomStatus;
    }

    char path[512];
    const int written = snprintf(
        path,
        sizeof(path),
        "%s/capture-%04d%02d%02d-%02d%02d%02d-%02x%02x%02x%02x.pcap",
        directory,
        localTime.tm_year + 1900,
        localTime.tm_mon + 1,
        localTime.tm_mday,
        localTime.tm_hour,
        localTime.tm_min,
        localTime.tm_sec,
        static_cast<unsigned int>(randomBytes[0]),
        static_cast<unsigned int>(randomBytes[1]),
        static_cast<unsigned int>(randomBytes[2]),
        static_cast<unsigned int>(randomBytes[3]));
    if (written < 0 || static_cast<size_t>(written) >= sizeof(path)) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, "capture path too long");
    }

    const int descriptor = open(path, O_CREAT | O_EXCL | O_NOFOLLOW | O_WRONLY | O_CLOEXEC, 0600);
    if (descriptor < 0) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "cannot create capture file");
    }
    close(descriptor);

    outPath = Tools::CopyCString(arena, Base::TextView::FromCString(path));
    if (outPath == nullptr) {
        (void)unlink(path);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
    }
    return Base::Status::Ok();
}

const char* FormatUintToArena(Base::Arena& arena, uint64_t value)
{
    Base::TextBuffer buffer(arena, 32);
    if (!buffer.AppendUint64(value).IsOk()) {
        return nullptr;
    }
    const char* text = nullptr;
    if (!buffer.ToCString(text).IsOk()) {
        return nullptr;
    }
    return text;
}

Base::Status Handle(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    const char* captureProgram = Tools::FindExecutable(TCPDUMP_PATHS);
    return CapturePackets(context, arguments, captureProgram, INTERFACE_DIRECTORY, CAPTURE_DIRECTORY, result);
}

}

Base::Status CapturePackets(
    ToolContext& context,
    const Json::JsonValue& arguments,
    const char* captureProgram,
    const char* interfaceDirectory,
    const char* captureDirectory,
    Json::JsonWriter& result)
{
    if (captureProgram == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "tcpdump is not available");
    }

    Tools::ToolArguments args(context.arena, arguments);
    Base::Status status = args.AllowOnly(ALLOWED_ARGUMENTS, sizeof(ALLOWED_ARGUMENTS) / sizeof(ALLOWED_ARGUMENTS[0]));
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView interfaceView = {nullptr, 0};
    status = args.ReadText("interface", 15, interfaceView);
    if (!status.IsOk()) {
        return status;
    }
    if (interfaceView.length == 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "interface: required");
    }
    if (!IsValidInterfaceName(interfaceView)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "interface: invalid name");
    }

    Base::TextView protocolView = {nullptr, 0};
    status = args.ReadText("protocol", 16, protocolView);
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView hostView = {nullptr, 0};
    status = args.ReadText("host", 64, hostView);
    if (!status.IsOk()) {
        return status;
    }

    int64_t portValue = 0;
    status = args.ReadInt64("port", 1, 65535, portValue);
    if (!status.IsOk()) {
        return status;
    }

    int64_t secondsValue = 10;
    status = args.ReadInt64("seconds", 1, 40, secondsValue);
    if (!status.IsOk()) {
        return status;
    }

    int64_t packetsValue = 1000;
    status = args.ReadInt64("packets", 1, 10000, packetsValue);
    if (!status.IsOk()) {
        return status;
    }

    int64_t snapBytesValue = 96;
    status = args.ReadInt64("snapBytes", 64, 1514, snapBytesValue);
    if (!status.IsOk()) {
        return status;
    }

    bool includeSsh = false;
    status = args.ReadBool("includeSsh", includeSsh);
    if (!status.IsOk()) {
        return status;
    }

    Policy::ToolGuard* guard = nullptr;
    status = Tools::RequireGuard(context, guard);
    if (!status.IsOk()) {
        return status;
    }

    Base::Arena localArena(LOCAL_CHUNK_BYTES, LOCAL_MAX_BYTES);
    const char* interfaceName = Tools::CopyCString(localArena, interfaceView);
    if (interfaceName == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
    }
    if (!InterfaceExists(interfaceDirectory, interfaceName)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "interface: not found");
    }

    Base::TextView excludeHost = {nullptr, 0};
    uint16_t excludePort = 0;
    bool sshExcluded = false;
    if (!includeSsh) {
        ParseSshConnection(excludeHost, excludePort, sshExcluded);
    }

    Platform::CaptureFilter filter = {
        protocolView,
        hostView,
        static_cast<uint16_t>(portValue),
        excludeHost,
        excludePort
    };
    Base::Array<const char*> filterWords(localArena);
    status = Platform::BuildCaptureFilter(localArena, filter, filterWords);
    if (!status.IsOk()) {
        return status;
    }

    status = PrepareCaptureDirectory(captureDirectory);
    if (!status.IsOk()) {
        return status;
    }

    int64_t lockDeadlineMs = System::MonotonicMs() + 500;
    if (context.deadlineMs < lockDeadlineMs) {
        lockDeadlineMs = context.deadlineMs;
    }
    System::StateLock lock;
    status = lock.Acquire(guard->StateDirectory(), "capture", lockDeadlineMs);
    if (!status.IsOk()) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "another capture is running");
    }

    PruneOldCaptures(localArena, captureDirectory);

    uint64_t freeBytes = 0;
    status = System::ReadFreeSpace(captureDirectory, freeBytes);
    if (!status.IsOk()) {
        return status;
    }
    const uint64_t requiredBytes = static_cast<uint64_t>(packetsValue) * (static_cast<uint64_t>(snapBytesValue) + 16ULL) + EXTRA_FREE_BYTES;
    if (freeBytes < requiredBytes) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "insufficient free space for capture");
    }

    const char* capturePath = nullptr;
    status = CreateCaptureFile(localArena, captureDirectory, capturePath);
    if (!status.IsOk()) {
        return status;
    }

    const char* snapText = FormatUintToArena(localArena, static_cast<uint64_t>(snapBytesValue));
    const char* packetsText = FormatUintToArena(localArena, static_cast<uint64_t>(packetsValue));
    if (snapText == nullptr || packetsText == nullptr) {
        (void)unlink(capturePath);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
    }

    Base::Array<const char*> argv(localArena);
    const char* const baseArgs[] = {
        captureProgram, "-i", interfaceName, "-n", "-p", "-U", "-s", snapText, "-c", packetsText, "-w", capturePath
    };
    for (size_t index = 0; index < sizeof(baseArgs) / sizeof(baseArgs[0]); ++index) {
        status = argv.Push(baseArgs[index]);
        if (!status.IsOk()) {
            (void)unlink(capturePath);
            return status;
        }
    }
    for (size_t index = 0; index < filterWords.Count(); ++index) {
        status = argv.Push(filterWords.At(index));
        if (!status.IsOk()) {
            (void)unlink(capturePath);
            return status;
        }
    }
    status = argv.Push(nullptr);
    if (!status.IsOk()) {
        (void)unlink(capturePath);
        return status;
    }

    Base::TextBuffer detail(localArena, 256);
    (void)detail.Append(Base::TextView::FromCString("capture "));
    (void)detail.Append(interfaceView);
    (void)detail.Append(Base::TextView::FromCString(" seconds="));
    (void)detail.AppendInt64(secondsValue);
    (void)detail.Append(Base::TextView::FromCString(" packets="));
    (void)detail.AppendInt64(packetsValue);
    Tools::RecordChange(context, "packet_capture", detail.View());

    const int64_t nowMs = System::MonotonicMs();
    int64_t captureDeadlineMs = nowMs + secondsValue * 1000;
    if (context.deadlineMs < captureDeadlineMs) {
        captureDeadlineMs = context.deadlineMs;
    }
    if (captureDeadlineMs <= nowMs) {
        (void)unlink(capturePath);
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, "deadline reached");
    }

    Base::TextBuffer standardOutput(localArena, 4096);
    Base::TextBuffer standardError(localArena, 4096);
    System::ProcessResult processResult = {false, 0, 0, false};
    const Base::Status runStatus = System::RunProcess(&argv.At(0), captureDeadlineMs, standardOutput, standardError, processResult);

    const char* stoppedBy = nullptr;
    if (runStatus.code == Base::StatusCode::TIMED_OUT || processResult.timedOut) {
        stoppedBy = "time";
    } else if (runStatus.IsOk() && processResult.exited && processResult.exitCode == 0) {
        stoppedBy = "count";
    } else {
        (void)unlink(capturePath);
        Base::TextView errorSnippet = standardError.View().Slice(0, 512);
        Base::TextView redacted = {nullptr, 0};
        if (!Policy::RedactText(localArena, errorSnippet, redacted).IsOk()) {
            redacted = Base::TextView::FromCString("***");
        }
        Base::TextBuffer message(context.arena, 600);
        (void)message.Append(Base::TextView::FromCString("tcpdump failed: "));
        (void)message.Append(redacted);
        const char* messageText = "tcpdump failed";
        (void)message.ToCString(messageText);
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, messageText);
    }

    struct stat fileInfo;
    uint64_t sizeBytes = 0;
    if (lstat(capturePath, &fileInfo) == 0 && fileInfo.st_size >= 0) {
        sizeBytes = static_cast<uint64_t>(fileInfo.st_size);
    }

    System::PcapReader reader;
    System::PcapSummary summary(localArena);
    if (sizeBytes > 0) {
        const Base::Status openStatus = reader.Open(capturePath);
        if (openStatus.IsOk()) {
            (void)System::SummarizePcap(localArena, reader, MAX_CONVERSATIONS, summary);
        } else {
            summary.isIncomplete = true;
        }
    }

    result.BeginObject();
    result.Key("path");
    result.Text(Base::TextView::FromCString(capturePath));
    result.Key("sizeBytes");
    result.Uint64(sizeBytes);
    result.Key("interface");
    result.Text(interfaceView);
    result.Key("packets");
    result.Uint64(summary.packets);
    result.Key("bytes");
    result.Uint64(summary.bytes);
    result.Key("firstTime");
    result.Int64(summary.packets > 0 ? summary.firstSeconds : 0);
    result.Key("lastTime");
    result.Int64(summary.packets > 0 ? summary.lastSeconds : 0);

    result.Key("protocols");
    result.BeginArray();
    for (size_t index = 0; index < summary.protocols.Count(); ++index) {
        const System::PacketProtocolCount& item = summary.protocols.At(index);
        result.BeginObject();
        result.Key("name");
        result.Text(Base::TextView::FromCString(item.name));
        result.Key("packets");
        result.Uint64(item.packets);
        result.Key("bytes");
        result.Uint64(item.bytes);
        result.EndObject();
    }
    result.EndArray();

    result.Key("conversations");
    result.BeginArray();
    for (size_t index = 0; index < summary.conversations.Count(); ++index) {
        const System::PacketConversation& item = summary.conversations.At(index);
        result.BeginObject();
        result.Key("protocol");
        result.Uint64(static_cast<uint64_t>(item.protocol));
        result.Key("source");
        result.Text(item.source);
        result.Key("sourcePort");
        result.Uint64(static_cast<uint64_t>(item.sourcePort));
        result.Key("destination");
        result.Text(item.destination);
        result.Key("destinationPort");
        result.Uint64(static_cast<uint64_t>(item.destinationPort));
        result.Key("packets");
        result.Uint64(item.packets);
        result.Key("bytes");
        result.Uint64(item.bytes);
        result.EndObject();
    }
    result.EndArray();

    result.Key("hasMoreConversations");
    result.Bool(summary.hasMoreConversations);
    result.Key("isIncomplete");
    result.Bool(summary.isIncomplete);
    result.Key("sshExcluded");
    result.Bool(sshExcluded);
    result.Key("stoppedBy");
    result.Text(Base::TextView::FromCString(stoppedBy));
    Tools::WriteDataNotice(result);
    result.EndObject();

    return Base::Status::Ok();
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "packet_capture",
    "Capture packets",
    "Capture packets on one interface for a short time with tcpdump. Returns a summary and the path of the pcap file on the device; packet contents are not returned. By default only headers are saved.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"interface\"],\"properties\":{\"interface\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":15,\"description\":\"Network interface name\"},\"protocol\":{\"type\":\"string\",\"enum\":[\"tcp\",\"udp\",\"icmp\",\"icmp6\",\"arp\",\"ip\",\"ip6\"],\"description\":\"Protocol filter\"},\"host\":{\"type\":\"string\",\"maxLength\":64,\"description\":\"IPv4 or IPv6 host address filter\"},\"port\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":65535,\"description\":\"TCP or UDP port filter\"},\"seconds\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":40,\"default\":10,\"description\":\"Capture duration in seconds\"},\"packets\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":10000,\"default\":1000,\"description\":\"Maximum packets to capture\"},\"snapBytes\":{\"type\":\"integer\",\"minimum\":64,\"maximum\":1514,\"default\":96,\"description\":\"Snapshot length in bytes\"},\"includeSsh\":{\"type\":\"boolean\",\"default\":false,\"description\":\"Include current SSH connection traffic\"}}}",
    RiskLevel::NEEDS_GRANT,
    IsAvailable,
    Handle
};

}
