// Docker 本地接口客户端：通过 /var/run/docker.sock 收发 HTTP 请求，不使用 docker 命令。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"

#include <stddef.h>
#include <stdint.h>

namespace Platform {

// Docker 的本地套接字 /var/run/docker.sock
extern const char* const DOCKER_SOCKET_PATH;

// 套接字是否存在并且是套接字
bool IsDockerAvailable(const char* socketPath);

// 容器的编号或名字是否合法：1 到 128 个字母、数字、'_'、'.'、'-'，第一个是字母或数字
bool IsValidContainerName(Base::TextView name);

// 一个容器；createdAt 为 UTC 秒；ports 形如 "0.0.0.0:8080->80/tcp"
struct ContainerInfo {
    // 容器编号，取 Id 的前 12 个字符
    Base::TextView id;
    // 容器名字，取 Names 第一项并去掉开头的 '/'
    Base::TextView name;
    // 镜像名字
    Base::TextView image;
    // 容器状态，例如 running
    Base::TextView state;
    // 状态说明文本
    Base::TextView status;
    // 创建时间，UTC 秒
    int64_t createdAt;
    // 端口映射数组，指向 arena，可以为 nullptr
    const Base::TextView* ports;
    // 端口映射的个数
    size_t portCount;
};

// 一次请求的回答；body 指向 arena
struct DockerResponse {
    // HTTP 状态码
    int statusCode;
    // 回答是否采用 chunked 传输编码
    bool isChunked;
    // 回答正文，指向 arena
    Base::TextView body;
    // 正文是否因超过上限被截断
    bool isTruncated;
};

// 发送一个请求；method 为 "GET" 或 "POST"；path 只能由本程序拼成，不能含空格和控制字符。
// 连接失败返回 UNAVAILABLE，超时返回 TIMED_OUT；HTTP 错误码由调用者判断
[[nodiscard]] Base::Status RequestDocker(Base::Arena& arena, const char* socketPath, const char* method, const char* path, size_t maximumBodyBytes, int64_t deadlineMs, DockerResponse& response);

// 解析 GET /containers/json 的回答，只取上面列出的内容，不读取标签和环境变量
[[nodiscard]] Base::Status ParseContainers(Base::Arena& arena, Base::TextView bodyJson, Base::Array<ContainerInfo>& containers);

// 列出容器，includeStopped 为 true 时包括没有运行的
[[nodiscard]] Base::Status ListContainers(Base::Arena& arena, const char* socketPath, bool includeStopped, int64_t deadlineMs, Base::Array<ContainerInfo>& containers);

// 容器日志的最后 lines 行，标准输出和标准错误合在一起；找不到容器返回 NOT_FOUND
[[nodiscard]] Base::Status ReadContainerLogs(Base::Arena& arena, const char* socketPath, Base::TextView container, size_t lines, int64_t deadlineMs, Base::TextView& text, bool& isTruncated);

// 容器动作
enum class ContainerAction {
    // 启动容器
    START,
    // 停止容器
    STOP,
    // 重启容器
    RESTART
};

// 执行动作；已经是目标状态时 changed 为 false；找不到容器返回 NOT_FOUND
[[nodiscard]] Base::Status ControlContainer(Base::Arena& arena, const char* socketPath, Base::TextView container, ContainerAction action, int64_t deadlineMs, bool& changed);

}
