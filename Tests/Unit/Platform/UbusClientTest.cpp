// ubus 客户端的单元测试：没有 ubusd 时连接失败，没有连接时调用失败。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Json/JsonWriter.h"
#include "Platform/UbusClient.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

using Base::Arena;
using Base::Status;
using Base::StatusCode;
using Base::TextBuffer;
using Json::JsonWriter;
using Platform::UbusClient;

namespace {
// 默认内存池的块大小与总量上限
const size_t DEFAULT_CHUNK_BYTES = 1024;
const size_t DEFAULT_MAX_BYTES = 1048576;

// 回复缓冲的上限
const size_t REPLY_LIMIT = 4096;

// ubusd 的 Unix 套接字路径
const char* const UBUS_SOCKET_PATH = "/var/run/ubus/ubus.sock";

// 判断运行环境里是否有 ubusd：连得上套接字说明有
bool HasUbusDaemon()
{
    const int socketDescriptor = socket(AF_UNIX, SOCK_STREAM, 0);
    if (socketDescriptor < 0) {
        return false;
    }
    struct sockaddr_un address;
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    const size_t pathLength = strlen(UBUS_SOCKET_PATH);
    if (pathLength >= sizeof(address.sun_path)) {
        close(socketDescriptor);
        return false;
    }
    memcpy(address.sun_path, UBUS_SOCKET_PATH, pathLength + 1);
    const bool connected = connect(socketDescriptor, reinterpret_cast<const struct sockaddr*>(&address), sizeof(address)) == 0;
    close(socketDescriptor);
    return connected;
}
}

TEST_CASE(UbusClientConnectWithoutDaemon)
{
    if (HasUbusDaemon()) {
        // 运行时真的有 ubusd，这一项依赖没有 ubusd 的环境，跳过并说明
        printf("ubusd is running; skipped the Connect failure check\n");
        return;
    }
    UbusClient client;
    Status status = client.Connect();
    CHECK(status.code == StatusCode::UNAVAILABLE);
    CHECK_TEXT("ubus is not available", status.message);
}

TEST_CASE(UbusClientCallWithoutConnect)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer reply(arena, REPLY_LIMIT);
    UbusClient client;
    Status status = client.Call("system", "board", nullptr, 1000, reply);
    CHECK(status.code == StatusCode::UNAVAILABLE);
    CHECK_UINT(0, reply.View().length);
}

TEST_CASE(UbusClientListWithoutConnect)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, REPLY_LIMIT);
    JsonWriter writer(output);
    UbusClient client;
    size_t totalCount = 0;
    Status status = client.List(nullptr, 10, writer, totalCount);
    CHECK(status.code == StatusCode::UNAVAILABLE);
    CHECK_TEXT("ubus is not connected", status.message);
    CHECK_UINT(0, totalCount);
}
