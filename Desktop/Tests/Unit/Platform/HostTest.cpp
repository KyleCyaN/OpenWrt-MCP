// 平台主机环境单元测试：验证主机名解析与程序文件路径检查。
// SPDX-License-Identifier: GPL-3.0-only
#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/TextView.h"
#include "Platform/Host.h"
#include "Support/TestFramework.h"

// localhost 能解析，结果里有 127.0.0.1 或 ::1
TEST_CASE(PlatformHostResolveLocalhost)
{
    Base::Arena arena(4096, 65536);
    Base::Array<Base::TextView> addresses(arena);
    CHECK(Platform::ResolveHost(arena, Base::TextView{"localhost", 9}, addresses).IsOk());
    CHECK(addresses.Count() > 0);

    bool foundLoopback = false;
    for (size_t index = 0; index < addresses.Count(); ++index) {
        if (addresses.At(index).Equals(Base::TextView{"127.0.0.1", 9}) ||
            addresses.At(index).Equals(Base::TextView{"::1", 3})) {
            foundLoopback = true;
            break;
        }
    }
    CHECK(foundLoopback);
}

// 无效主机名返回 NOT_FOUND
TEST_CASE(PlatformHostResolveNotFound)
{
    Base::Arena arena(4096, 65536);
    Base::Array<Base::TextView> addresses(arena);
    Base::Status status = Platform::ResolveHost(arena, Base::TextView{"no such host.invalid", 20}, addresses);
    CHECK(!status.IsOk());
    CHECK(status.code == Base::StatusCode::NOT_FOUND);
}

// IsProgramFile 对 PLATFORM_HELPER_PATH 为真，对相对路径、不存在的文件、文件夹为假
TEST_CASE(PlatformHostIsProgramFile)
{
    Base::Arena arena(4096, 65536);
    CHECK(Platform::IsProgramFile(arena, Base::TextView::FromCString(PLATFORM_HELPER_PATH)));
    CHECK(!Platform::IsProgramFile(arena, Base::TextView{"PlatformHelper", 14}));
#ifdef _WIN32
    CHECK(!Platform::IsProgramFile(arena, Base::TextView{"C:\\no_such_file_12345.exe", 26}));
    CHECK(!Platform::IsProgramFile(arena, Base::TextView{"C:\\Windows", 10}));
#else
    CHECK(!Platform::IsProgramFile(arena, Base::TextView{"/no_such_file_12345", 19}));
    CHECK(!Platform::IsProgramFile(arena, Base::TextView{"/tmp", 4}));
#endif
}
