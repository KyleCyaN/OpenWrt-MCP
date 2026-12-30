// ubus 客户端：连接 ubusd，同步调用其他进程注册的 ubus 对象方法。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Status.h"
#include "Base/TextBuffer.h"

#include <stddef.h>

namespace Json {
class JsonWriter;
}

namespace Platform {

// ubus 客户端：持有一个 ubus 连接，析构时释放
class UbusClient {
public:
    UbusClient();
    ~UbusClient();
    UbusClient(const UbusClient&) = delete;
    UbusClient& operator=(const UbusClient&) = delete;

    // 连接 ubusd；已连接时直接返回成功，连接不上返回 UNAVAILABLE
    [[nodiscard]] Base::Status Connect();

    // 同步调用 objectName 对象上名为 methodName 的方法；
    // argumentsJson 为空指针时按 "{}" 处理，reply 追加收到的 JSON 文本；
    // 调用成功但对方没有返回内容时，reply 为 {}，返回 Ok
    [[nodiscard]] Base::Status Call(const char* objectName, const char* methodName, const char* argumentsJson, int timeoutMs, Base::TextBuffer& reply);

    // 把匹配的 ubus 对象写成一个 JSON 数组：[{"name":"system","methods":{"board":{},"watchdog":{"frequency":"integer"}}}]；
    // pattern 为 nullptr 时列出全部，末尾可以是 *；最多写 maximumCount 个；totalCount 为匹配总数
    [[nodiscard]] Base::Status List(const char* pattern, size_t maximumCount, Json::JsonWriter& writer, size_t& totalCount);

private:
    // 实际的 libubus 连接上下文，空指针表示尚未连接
    void* connection;
};

}
