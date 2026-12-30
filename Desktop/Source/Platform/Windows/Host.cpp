// Windows 主机环境实现：使用 WinSock 解析主机、定位 OpenSSH 与读取宽字符命令行参数。
// SPDX-License-Identifier: GPL-3.0-only
#include "Platform/Host.h"

#include "Base/TextBuffer.h"
#include "Text/WideText.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <shellapi.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace Platform {

namespace {

// 最多保留的解析地址数量
const size_t MAX_RESOLVED_ADDRESSES = 16;

// 检查地址是否已在列表中
bool ContainsAddress(const Base::Array<Base::TextView>& addresses, Base::TextView candidate)
{
    for (size_t index = 0; index < addresses.Count(); ++index) {
        if (addresses.At(index).Equals(candidate)) {
            return true;
        }
    }
    return false;
}

}

// 把主机名解析成 IP 文本，保持系统给的顺序，去掉重复，最多 16 个
Base::Status ResolveHost(Base::Arena& arena, Base::TextView host, Base::Array<Base::TextView>& addresses)
{
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "cannot initialize network");
    }

    wchar_t* wideHost = nullptr;
    Base::Status status = Text::ToWide(arena, host, wideHost);
    if (!status.IsOk()) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, "host name not found");
    }

    ADDRINFOW hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    ADDRINFOW* result = nullptr;
    if (GetAddrInfoW(wideHost, nullptr, &hints, &result) != 0 || result == nullptr) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, "host name not found");
    }

    for (ADDRINFOW* entry = result; entry != nullptr && addresses.Count() < MAX_RESOLVED_ADDRESSES; entry = entry->ai_next) {
        wchar_t addressWide[64];
        memset(addressWide, 0, sizeof(addressWide));
        uint32_t scopeId = 0;

        if (entry->ai_family == AF_INET) {
            const sockaddr_in* ipv4 = reinterpret_cast<const sockaddr_in*>(entry->ai_addr);
            if (InetNtopW(AF_INET, &ipv4->sin_addr, addressWide, 64) == nullptr) {
                continue;
            }
        } else if (entry->ai_family == AF_INET6) {
            const sockaddr_in6* ipv6 = reinterpret_cast<const sockaddr_in6*>(entry->ai_addr);
            if (InetNtopW(AF_INET6, &ipv6->sin6_addr, addressWide, 64) == nullptr) {
                continue;
            }
            scopeId = static_cast<uint32_t>(ipv6->sin6_scope_id);
        } else {
            continue;
        }

        Base::TextView addressUtf8;
        if (!Text::ToUtf8(arena, addressWide, addressUtf8).IsOk()) {
            continue;
        }

        if (scopeId != 0) {
            Base::TextBuffer buffer(arena, 128);
            if (!buffer.Append(addressUtf8).IsOk() ||
                !buffer.Append(Base::TextView{"%", 1}).IsOk() ||
                !buffer.AppendUint64(scopeId).IsOk()) {
                continue;
            }
            addressUtf8 = buffer.View();
        }

        if (!ContainsAddress(addresses, addressUtf8)) {
            if (!addresses.Push(addressUtf8).IsOk()) {
                FreeAddrInfoW(result);
                return Base::Status::Fail(Base::StatusCode::TOO_LARGE, "too many addresses");
            }
        }
    }

    FreeAddrInfoW(result);
    if (addresses.Count() == 0) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, "host name not found");
    }
    return Base::Status::Ok();
}

// 系统 ssh 程序的完整路径；没有返回 NOT_FOUND "ssh client not found"
Base::Status FindSystemSsh(Base::Arena& arena, Base::TextView& program)
{
    wchar_t systemDirectory[MAX_PATH];
    UINT length = GetSystemDirectoryW(systemDirectory, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, "ssh client not found");
    }

    const wchar_t suffix[] = L"\\OpenSSH\\ssh.exe";
    const size_t suffixLength = sizeof(suffix) / sizeof(wchar_t);
    if (static_cast<size_t>(length) + suffixLength > MAX_PATH) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, "ssh client not found");
    }

    wchar_t fullPath[MAX_PATH];
    memcpy(fullPath, systemDirectory, static_cast<size_t>(length) * sizeof(wchar_t));
    memcpy(fullPath + length, suffix, suffixLength * sizeof(wchar_t));

    DWORD attributes = GetFileAttributesW(fullPath);
    if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, "ssh client not found");
    }

    return Text::ToUtf8(arena, fullPath, program);
}

// 取本进程的命令行参数（不含程序自己），转成 UTF-8
Base::Status ReadArguments(Base::Arena& arena, int argumentCount, char** argumentValues, Base::Array<Base::TextView>& arguments)
{
    (void)argumentCount;
    (void)argumentValues;

    int wideCount = 0;
    LPWSTR* wideArgs = CommandLineToArgvW(GetCommandLineW(), &wideCount);
    if (wideArgs == nullptr) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, "cannot read command line");
    }

    for (int index = 1; index < wideCount; ++index) {
        Base::TextView utf8Arg;
        Base::Status status = Text::ToUtf8(arena, wideArgs[index], utf8Arg);
        if (!status.IsOk()) {
            LocalFree(wideArgs);
            return status;
        }
        status = arguments.Push(utf8Arg);
        if (!status.IsOk()) {
            LocalFree(wideArgs);
            return status;
        }
    }

    LocalFree(wideArgs);
    return Base::Status::Ok();
}

// 路径是不是绝对路径并且文件存在（不是文件夹）
bool IsProgramFile(Base::Arena& arena, Base::TextView path)
{
    if (path.length < 3) {
        return false;
    }
    char drive = path.data[0];
    bool isLetter = (drive >= 'A' && drive <= 'Z') || (drive >= 'a' && drive <= 'z');
    if (!isLetter || path.data[1] != ':' || (path.data[2] != '\\' && path.data[2] != '/')) {
        return false;
    }

    wchar_t* widePath = nullptr;
    if (!Text::ToWide(arena, path, widePath).IsOk()) {
        return false;
    }
    DWORD attributes = GetFileAttributesW(widePath);
    return attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

}
