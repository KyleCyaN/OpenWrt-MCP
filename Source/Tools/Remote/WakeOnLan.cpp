// 工具 wake_on_lan：在本地网络接口上发送 Wake-on-LAN 魔术包。
// SPDX-License-Identifier: GPL-3.0-only
#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/UciStore.h"
#include "Platform/WakeTarget.h"
#include "System/FileReader.h"
#include "Tools/GuardSupport.h"
#include "Tools/Tool.h"
#include "Tools/ToolSupport.h"

#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

namespace {

const size_t LOCAL_ARENA_CHUNK_BYTES = 65536;
const size_t LOCAL_ARENA_MAX_BYTES = 8388608;
const size_t MAX_TEXT_FILE_BYTES = 1048576;
const size_t MAX_HOST_LENGTH = 63;
const size_t MAX_INTERFACE_LENGTH = 15;
const size_t MAX_MAC_LENGTH = 32;
const int WAKE_PACKET_COUNT = 3;
const uint16_t WAKE_PORT = 9;
const long WAKE_INTERVAL_NS = 100000000L;

bool IsHostChar(char character)
{
    return (character >= 'a' && character <= 'z') ||
           (character >= 'A' && character <= 'Z') ||
           (character >= '0' && character <= '9') ||
           character == '-' || character == '_' || character == '.';
}

bool IsValidHostName(Base::TextView host)
{
    if (host.data == nullptr || host.length == 0 || host.length > MAX_HOST_LENGTH) {
        return false;
    }
    for (size_t index = 0; index < host.length; ++index) {
        if (!IsHostChar(host.data[index])) {
            return false;
        }
    }
    return true;
}

bool IsValidInterfaceName(Base::TextView interfaceName)
{
    if (interfaceName.data == nullptr || interfaceName.length == 0 || interfaceName.length > MAX_INTERFACE_LENGTH) {
        return false;
    }
    if (interfaceName.data[0] == '-' || interfaceName.data[0] == '.') {
        return false;
    }
    for (size_t index = 0; index < interfaceName.length; ++index) {
        if (!IsHostChar(interfaceName.data[index])) {
            return false;
        }
    }
    return true;
}

void FormatMacAddress(const unsigned char (&address)[6], char (&output)[18])
{
    static const char HEX_DIGITS[] = "0123456789abcdef";
    for (size_t byteIndex = 0; byteIndex < 6; ++byteIndex) {
        output[byteIndex * 3] = HEX_DIGITS[(address[byteIndex] >> 4) & 0x0FU];
        output[byteIndex * 3 + 1] = HEX_DIGITS[address[byteIndex] & 0x0FU];
        if (byteIndex < 5) {
            output[byteIndex * 3 + 2] = ':';
        }
    }
    output[17] = '\0';
}

bool CheckInterfaceExists(const char* interfaceDirectory, const char* interfaceName)
{
    char pathBuffer[512];
    const int written = snprintf(pathBuffer, sizeof(pathBuffer), "%s/%s", interfaceDirectory, interfaceName);
    if (written < 0 || static_cast<size_t>(written) >= sizeof(pathBuffer)) {
        return false;
    }
    struct stat entryStat;
    return stat(pathBuffer, &entryStat) == 0;
}

bool ResolveHostMac(Base::Arena& localArena, Base::TextView host, unsigned char (&address)[6])
{
    Platform::UciPackage dhcpPackage = {};
    const Base::Status uciStatus = Platform::ReadUciPackage(
        localArena,
        Platform::SYSTEM_UCI_DIRECTORIES,
        Base::TextView::FromCString("dhcp"),
        true,
        dhcpPackage);
    if (uciStatus.IsOk()) {
        const Base::TextView hostType = Base::TextView::FromCString("host");
        for (size_t sectionIndex = 0; sectionIndex < dhcpPackage.sectionCount; ++sectionIndex) {
            const Platform::UciSection& section = dhcpPackage.sections[sectionIndex];
            if (!section.type.Equals(hostType)) {
                continue;
            }
            const Base::TextView nameValue = Platform::FindUciValue(section, "name");
            if (!nameValue.EqualsIgnoreCase(host)) {
                continue;
            }
            const Base::TextView macValue = Platform::FindUciValue(section, "mac");
            if (Platform::ParseWakeAddress(macValue, address)) {
                return true;
            }
        }
    }

    Base::TextBuffer ethersBuffer(localArena, MAX_TEXT_FILE_BYTES);
    const Base::Status ethersStatus = System::ReadFile("/etc/ethers", ethersBuffer);
    if (ethersStatus.IsOk() || ethersStatus.code == Base::StatusCode::TOO_LARGE) {
        if (Platform::FindEthersAddress(ethersBuffer.View(), host, address)) {
            return true;
        }
    }

    Base::TextBuffer leasesBuffer(localArena, MAX_TEXT_FILE_BYTES);
    const Base::Status leasesStatus = System::ReadFile("/tmp/dhcp.leases", leasesBuffer);
    if (leasesStatus.IsOk() || leasesStatus.code == Base::StatusCode::TOO_LARGE) {
        if (Platform::FindLeaseAddress(leasesBuffer.View(), host, address)) {
            return true;
        }
    }

    return false;
}

bool DefaultWakeSender(void* senderContext, const char* interfaceName, const unsigned char* packet, size_t length)
{
    (void)senderContext;
    if (interfaceName == nullptr || packet == nullptr || length != Platform::WAKE_PACKET_BYTES) {
        return false;
    }

    const int socketFd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (socketFd < 0) {
        return false;
    }

    struct ifreq interfaceRequest;
    memset(&interfaceRequest, 0, sizeof(interfaceRequest));
    const int nameWritten = snprintf(interfaceRequest.ifr_name, sizeof(interfaceRequest.ifr_name), "%s", interfaceName);
    if (nameWritten < 0 || static_cast<size_t>(nameWritten) >= sizeof(interfaceRequest.ifr_name)) {
        close(socketFd);
        return false;
    }

    if (ioctl(socketFd, SIOCGIFFLAGS, &interfaceRequest) < 0) {
        close(socketFd);
        return false;
    }
    if ((interfaceRequest.ifr_flags & IFF_UP) == 0 || (interfaceRequest.ifr_flags & IFF_BROADCAST) == 0) {
        close(socketFd);
        return false;
    }

    const int broadcastEnabled = 1;
    if (setsockopt(socketFd, SOL_SOCKET, SO_BROADCAST, &broadcastEnabled, sizeof(broadcastEnabled)) < 0) {
        close(socketFd);
        return false;
    }

    const size_t interfaceLength = strlen(interfaceName);
    if (setsockopt(socketFd, SOL_SOCKET, SO_BINDTODEVICE, interfaceName, static_cast<socklen_t>(interfaceLength + 1)) < 0) {
        close(socketFd);
        return false;
    }

    struct sockaddr_in destination;
    memset(&destination, 0, sizeof(destination));
    destination.sin_family = AF_INET;
    destination.sin_port = htons(WAKE_PORT);
    destination.sin_addr.s_addr = htonl(INADDR_BROADCAST);

    for (int attempt = 0; attempt < WAKE_PACKET_COUNT; ++attempt) {
        const ssize_t sentBytes = sendto(
            socketFd,
            packet,
            length,
            0,
            reinterpret_cast<const struct sockaddr*>(&destination),
            sizeof(destination));
        if (sentBytes != static_cast<ssize_t>(length)) {
            close(socketFd);
            return false;
        }
        if (attempt + 1 < WAKE_PACKET_COUNT) {
            struct timespec delay;
            delay.tv_sec = 0;
            delay.tv_nsec = WAKE_INTERVAL_NS;
            while (nanosleep(&delay, &delay) == -1 && errno == EINTR) {
            }
        }
    }

    close(socketFd);
    return true;
}

}

namespace Tools::WakeOnLan {

using WakeSender = bool (*)(void* context, const char* interfaceName, const unsigned char* packet, size_t length);

Base::Status SendWake(
    ToolContext& context,
    const Json::JsonValue& arguments,
    const char* interfaceDirectory,
    WakeSender sender,
    void* senderContext,
    Json::JsonWriter& result)
{
    static const char* const ALLOWED_NAMES[] = {"mac", "host", "interface"};

    const ToolArguments parser(context.arena, arguments);
    Base::Status status = parser.AllowOnly(ALLOWED_NAMES, sizeof(ALLOWED_NAMES) / sizeof(ALLOWED_NAMES[0]));
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView macText = {nullptr, 0};
    status = parser.ReadText("mac", MAX_MAC_LENGTH, macText);
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView hostText = {nullptr, 0};
    status = parser.ReadText("host", MAX_HOST_LENGTH, hostText);
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView interfaceText = Base::TextView::FromCString("br-lan");
    status = parser.ReadText("interface", MAX_INTERFACE_LENGTH, interfaceText);
    if (!status.IsOk()) {
        return status;
    }

    const bool hasMac = macText.length > 0;
    const bool hasHost = hostText.length > 0;
    if (hasMac == hasHost) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "provide exactly one of mac or host");
    }

    unsigned char targetAddress[6] = {};
    if (hasMac) {
        if (!Platform::ParseWakeAddress(macText, targetAddress)) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "mac: invalid unicast MAC address");
        }
    } else {
        if (!IsValidHostName(hostText)) {
            return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "host: invalid host name");
        }
    }

    if (!IsValidInterfaceName(interfaceText)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "interface: invalid interface name");
    }

    Policy::ToolGuard* guard = nullptr;
    status = Tools::RequireGuard(context, guard);
    if (!status.IsOk()) {
        return status;
    }

    Base::Arena localArena(LOCAL_ARENA_CHUNK_BYTES, LOCAL_ARENA_MAX_BYTES);
    const char* interfaceCString = Tools::CopyCString(localArena, interfaceText);
    if (interfaceCString == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
    }

    if (interfaceDirectory == nullptr || !CheckInterfaceExists(interfaceDirectory, interfaceCString)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "interface: not an active broadcast interface");
    }

    if (hasHost) {
        if (!ResolveHostMac(localArena, hostText, targetAddress)) {
            return Base::Status::Fail(Base::StatusCode::NOT_FOUND, "no MAC address is known for this host");
        }
    }

    char formattedMac[18];
    FormatMacAddress(targetAddress, formattedMac);

    char detailBuffer[128];
    const int detailWritten = snprintf(detailBuffer, sizeof(detailBuffer), "wake %s on %s", formattedMac, interfaceCString);
    if (detailWritten < 0 || static_cast<size_t>(detailWritten) >= sizeof(detailBuffer)) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, "failed to format audit detail");
    }
    Tools::RecordChange(context, "wake_on_lan", Base::TextView::FromCString(detailBuffer));

    unsigned char packet[Platform::WAKE_PACKET_BYTES] = {};
    Platform::BuildWakePacket(targetAddress, packet);

    if (sender == nullptr || !sender(senderContext, interfaceCString, packet, Platform::WAKE_PACKET_BYTES)) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "cannot send the packet");
    }

    result.BeginObject();
    result.Key("mac");
    result.Text(Base::TextView::FromCString(formattedMac));
    result.Key("interface");
    result.Text(interfaceText);
    result.Key("packetsSent");
    result.Int64(WAKE_PACKET_COUNT);
    result.Key("message");
    result.Text(Base::TextView::FromCString("The packet was sent. This does not confirm that the computer woke up."));
    Tools::WriteDataNotice(result);
    result.EndObject();

    return Base::Status::Ok();
}

static Base::Status Handle(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    return SendWake(context, arguments, "/sys/class/net", DefaultWakeSender, nullptr, result);
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "wake_on_lan",
    "Send a Wake-on-LAN packet",
    "Send a Wake-on-LAN magic packet on a local interface. It reports only that the packet was sent, not that the computer woke up.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{\"mac\":{\"type\":\"string\",\"description\":\"Target unicast MAC address\"},\"host\":{\"type\":\"string\",\"description\":\"Target host name to look up in UCI, /etc/ethers, or DHCP leases\",\"minLength\":1,\"maxLength\":63},\"interface\":{\"type\":\"string\",\"description\":\"Local broadcast network interface name\",\"minLength\":1,\"maxLength\":15,\"default\":\"br-lan\"}}}",
    RiskLevel::RECOVERABLE,
    nullptr,
    Handle,
};

}
