// Docker 本地接口客户端的单元测试：fork 子进程在临时目录里监听本地套接字，按脚本返回回答。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "System/Clock.h"
#include "Platform/DockerClient.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

using Base::Arena;
using Base::Array;
using Base::Status;
using Base::StatusCode;
using Base::TextView;
using Platform::ContainerAction;
using Platform::ContainerInfo;
using Platform::DockerResponse;
using Platform::ParseContainers;
using Platform::ReadContainerLogs;
using Platform::RequestDocker;

namespace {
// 测试用内存池的块大小与上限
const size_t TEST_ARENA_CHUNK_BYTES = 4096;
const size_t TEST_ARENA_MAX_BYTES = 1048576;

// 一次请求的期限（毫秒）
const int64_t TEST_DEADLINE_MS = 3000;

// 流控测试里每次发送一个字节前的等待毫秒数
const int STREAM_WAIT_MS = 1;

// 发送方式：返回 true 表示还要继续逐字节发送，false 表示发完就关闭连接
typedef bool (*SendStep)(const char* payload, size_t sentBefore, size_t totalBytes, int connectionFd);

// 发送一段数据，检查返回值；没有发完时返回 false
bool SendBytes(int connectionFd, const char* data, size_t dataBytes)
{
    const ssize_t sentCount = send(connectionFd, data, dataBytes, MSG_NOSIGNAL);
    return sentCount >= 0 && static_cast<size_t>(sentCount) == dataBytes;
}

// 每次只发一个字节，发完就关闭；发送失败时不再继续
bool SendOneByteAtATime(const char* payload, size_t sentBefore, size_t totalBytes, int connectionFd)
{
    if (sentBefore >= totalBytes) {
        return false;
    }
    if (!SendBytes(connectionFd, payload + sentBefore, 1)) {
        // 连接已断开，结束回答
        return false;
    }
    return true;
}

// 一次性发完就关闭；发送失败时也结束
bool SendAllAtOnce(const char* payload, size_t sentBefore, size_t totalBytes, int connectionFd)
{
    if (sentBefore >= totalBytes) {
        return false;
    }
    if (!SendBytes(connectionFd, payload + sentBefore, totalBytes - sentBefore)) {
        return false;
    }
    return false;
}

// 测试用的服务端：子进程在套接字上回答，并把收到的请求第一行写入文件
struct TestServer {
    // 套接字路径
    char socketPath[128];
    // 临时目录
    char directoryPath[128];
    // 记录请求第一行的文件
    char requestFilePath[128];
    // 子进程编号；0 表示没有启动
    pid_t childPid;
    // 子进程是否仍在运行
    bool isRunning;
};

// 拷贝字符串到定长数组，写不下时返回 false
bool CopyCString(char* target, size_t targetBytes, const char* source)
{
    const size_t sourceBytes = strlen(source);
    if (sourceBytes + 1 > targetBytes) {
        return false;
    }
    memcpy(target, source, sourceBytes + 1);
    return true;
}

// 读取请求的第一行（去掉 CRLF）写入缓冲，返回长度
size_t ReadRequestLine(int connectionFd, char* buffer, size_t bufferBytes)
{
    size_t length = 0;
    while (length + 1 < bufferBytes) {
        char byte = 0;
        const ssize_t received = recv(connectionFd, &byte, 1, 0);
        if (received <= 0) {
            break;
        }
        if (byte == '\n') {
            break;
        }
        if (byte != '\r') {
            buffer[length] = byte;
            ++length;
        }
    }
    buffer[length] = '\0';
    return length;
}

// 关闭描述符并返回是否成功
bool CloseDescriptor(int descriptor)
{
    const int closed = close(descriptor);
    return closed == 0;
}

// 删除文件或目录并检查返回值；目标本来就不存在时也算成功
bool RemovePath(const char* path, bool isDirectory)
{
    const int removed = isDirectory ? rmdir(path) : unlink(path);
    return removed == 0 || errno == ENOENT;
}

// 把请求第一行写到记录文件
void WriteRequestLine(const char* requestFilePath, const char* requestLine)
{
    const int fileDescriptor = open(requestFilePath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fileDescriptor < 0) {
        return;
    }
    const size_t lineBytes = strlen(requestLine);
    const ssize_t written = write(fileDescriptor, requestLine, lineBytes);
    if (written != static_cast<ssize_t>(lineBytes)) {
        // 没有写完整时删除文件，读取它的测试会因此失败
        const bool removed = RemovePath(requestFilePath, false);
        (void)removed;
    }
    // 关闭失败时无法再补救，文件内容已经写完
    const bool closed = CloseDescriptor(fileDescriptor);
    (void)closed;
}

// 子进程的服务循环：接收请求，记录第一行，按脚本回答
void RunServerChild(const char* socketPath, const char* requestFilePath, SendStep step, const char* payload, size_t payloadBytes)
{
    char requestLine[512];

    const int listener = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listener < 0) {
        _exit(1);
    }
    struct sockaddr_un address;
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    const size_t socketPathLength = strlen(socketPath);
    if (socketPathLength + 1 > sizeof(address.sun_path)) {
        _exit(1);
    }
    memcpy(address.sun_path, socketPath, socketPathLength + 1);
    // 旧套接字文件由 bind 覆盖，删除失败（ENOENT）不影响后续
    if (!RemovePath(socketPath, false)) {
        _exit(1);
    }
    if (bind(listener, reinterpret_cast<const struct sockaddr*>(&address), static_cast<socklen_t>(sizeof(address))) != 0) {
        _exit(1);
    }
    if (listen(listener, 1) != 0) {
        _exit(1);
    }

    const int connectionFd = accept(listener, nullptr, nullptr);
    if (connectionFd < 0) {
        _exit(1);
    }
    ReadRequestLine(connectionFd, requestLine, sizeof(requestLine));
    // 读完其余的头部直到空行，否则关闭时客户端会收到连接重置
    char headerLine[512];
    while (ReadRequestLine(connectionFd, headerLine, sizeof(headerLine)) > 0) {
    }
    WriteRequestLine(requestFilePath, requestLine);

    if (payload != nullptr && payloadBytes > 0) {
        size_t sentBytes = 0;
        while (sentBytes < payloadBytes) {
            const bool keepGoing = step(payload, sentBytes, payloadBytes, connectionFd);
            if (!keepGoing) {
                break;
            }
            ++sentBytes;
            usleep(static_cast<useconds_t>(STREAM_WAIT_MS) * 1000);
        }
    } else {
        // 不回答，等待客户端关闭连接
        char discard[64];
        for (;;) {
            const ssize_t received = recv(connectionFd, discard, sizeof(discard), 0);
            if (received <= 0) {
                break;
            }
        }
    }
    if (!CloseDescriptor(connectionFd)) {
        _exit(1);
    }
    if (!CloseDescriptor(listener)) {
        _exit(1);
    }
    _exit(0);
}

// 启动测试服务端：建立临时目录、套接字路径和请求记录文件；payload 为空时不回答
bool StartServer(TestServer& server, SendStep step, const char* payload, size_t payloadBytes)
{
    memset(&server, 0, sizeof(server));
    char directoryTemplate[] = "/tmp/openwrt-mcp-XXXXXX";
    char* directory = mkdtemp(directoryTemplate);
    if (directory == nullptr) {
        return false;
    }
    CopyCString(server.directoryPath, sizeof(server.directoryPath), directory);
    const int socketWritten = snprintf(server.socketPath, sizeof(server.socketPath), "%s/docker.sock", directory);
    if (socketWritten < 0 || static_cast<size_t>(socketWritten) >= sizeof(server.socketPath)) {
        return false;
    }
    const int requestWritten = snprintf(server.requestFilePath, sizeof(server.requestFilePath), "%s/request.txt", directory);
    if (requestWritten < 0 || static_cast<size_t>(requestWritten) >= sizeof(server.requestFilePath)) {
        return false;
    }

    const pid_t childPid = fork();
    if (childPid < 0) {
        return false;
    }
    if (childPid == 0) {
        RunServerChild(server.socketPath, server.requestFilePath, step, payload, payloadBytes);
    }
    server.childPid = childPid;
    server.isRunning = true;

    // 等待子进程建好套接字
    const int64_t startMs = System::MonotonicMs();
    while (System::MonotonicMs() - startMs < 2000) {
        struct stat fileInfo;
        if (stat(server.socketPath, &fileInfo) == 0) {
            break;
        }
        usleep(1000);
    }
    return true;
}

// 结束测试服务端并删除临时文件与目录
void StopServer(TestServer& server)
{
    if (server.childPid > 0 && server.isRunning) {
        int status = 0;
        const pid_t waited = waitpid(server.childPid, &status, WNOHANG);
        if (waited == 0) {
            // 子进程还在运行，强制结束后再回收；失败时不再处理
            const int killed = kill(server.childPid, SIGKILL);
            if (killed == 0) {
                const pid_t reaped = waitpid(server.childPid, &status, 0);
                if (reaped < 0) {
                    // 回收失败时进程状态未知，继续清理临时文件
                    server.isRunning = false;
                }
            }
        }
        server.isRunning = false;
    }
    if (server.socketPath[0] != '\0') {
        // 文件不存在时 errno 为 ENOENT，删除失败也不影响后续清理
        const bool removedSocket = RemovePath(server.socketPath, false);
        (void)removedSocket;
    }
    if (server.requestFilePath[0] != '\0') {
        // 文件不存在时 errno 为 ENOENT，删除失败也不影响后续清理
        const bool removedRequest = RemovePath(server.requestFilePath, false);
        (void)removedRequest;
    }
    if (server.directoryPath[0] != '\0') {
        // 目录不存在时 errno 为 ENOENT，删除失败也不影响后续
        const bool removedDirectory = RemovePath(server.directoryPath, true);
        (void)removedDirectory;
    }
}

// 读取请求记录文件的第一行，去掉结尾的换行
bool ReadRecordedRequest(const TestServer& server, char* buffer, size_t bufferBytes)
{
    FILE* file = fopen(server.requestFilePath, "r");
    if (file == nullptr) {
        return false;
    }
    char* readLine = fgets(buffer, static_cast<int>(bufferBytes), file);
    fclose(file);
    if (readLine == nullptr) {
        return false;
    }
    size_t length = strlen(buffer);
    while (length > 0 && (buffer[length - 1] == '\n' || buffer[length - 1] == '\r')) {
        buffer[length - 1] = '\0';
        --length;
    }
    return true;
}

// 各测试用到的回答
const char* const REPLY_CONTENT_LENGTH = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
// 有两个头部字段的回答，确认逐行解析
const char* const REPLY_TWO_HEADERS = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello";
const char* const REPLY_CHUNKED = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nhello \r\n3;ext=1\r\nwor\r\n2\r\nld\r\n0\r\n\r\n";
const char* const REPLY_NO_CONTENT = "HTTP/1.1 204 No Content\r\n\r\n";
const char* const REPLY_NOT_MODIFIED = "HTTP/1.1 304 Not Modified\r\n\r\n";
const char* const REPLY_NOT_FOUND = "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
const char* const REPLY_BODY_TO_CLOSE = "HTTP/1.1 200 OK\r\n\r\nclose body";
const char* const REPLY_INCOMPLETE_HEADER = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n";
const char* const REPLY_BAD_CHUNK = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nFFFFFFFFF\r\n";
const char* const REPLY_LONG_BODY = "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n"
    "0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789";

// 一次请求的期限
int64_t MakeDeadline()
{
    return System::MonotonicMs() + TEST_DEADLINE_MS;
}

// 用字符串构造视图
TextView MakeTextView(const char* text)
{
    return TextView::FromCString(text);
}

// 拼出一条日志帧：state 为 1 表示标准输出，2 表示标准错误
void AppendFrame(char* buffer, size_t& used, unsigned char state, const char* text)
{
    const size_t textBytes = strlen(text);
    const char header[8] = {static_cast<char>(state), 0, 0, 0,
        static_cast<char>((textBytes >> 24) & 0xFF),
        static_cast<char>((textBytes >> 16) & 0xFF),
        static_cast<char>((textBytes >> 8) & 0xFF),
        static_cast<char>(textBytes & 0xFF)};
    memcpy(buffer + used, header, sizeof(header));
    used += sizeof(header);
    memcpy(buffer + used, text, textBytes);
    used += textBytes;
    buffer[used] = '\0';
}
}

TEST_CASE(DockerClientAvailableCheck)
{
    // 不存在的路径不是套接字
    CHECK(!Platform::IsDockerAvailable("/tmp/openwrt-mcp-no-such-socket-path.sock"));
    CHECK(!Platform::IsDockerAvailable(nullptr));
}

TEST_CASE(DockerClientInvalidArguments)
{
    Arena arena(TEST_ARENA_CHUNK_BYTES, TEST_ARENA_MAX_BYTES);
    DockerResponse response;
    Status status = RequestDocker(arena, "/tmp/openwrt-mcp-no-such.sock", "PUT", "/containers/json", 4096, MakeDeadline(), response);
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("invalid docker request", status.message);
    status = RequestDocker(arena, "/tmp/openwrt-mcp-no-such.sock", "GET", "no-slash", 4096, MakeDeadline(), response);
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("invalid docker request", status.message);
    status = RequestDocker(arena, "/tmp/openwrt-mcp-no-such.sock", "GET", "/bad path", 4096, MakeDeadline(), response);
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("invalid docker request", status.message);

    // 套接字不存在时连接失败
    status = RequestDocker(arena, "/tmp/openwrt-mcp-no-such.sock", "GET", "/containers/json", 4096, MakeDeadline(), response);
    CHECK(status.code == StatusCode::UNAVAILABLE);
    CHECK_TEXT("cannot connect to docker", status.message);
}

TEST_CASE(DockerClientContainerNames)
{
    CHECK(Platform::IsValidContainerName(MakeTextView("web1")));
    CHECK(Platform::IsValidContainerName(MakeTextView("a_b.c-d")));
    CHECK(!Platform::IsValidContainerName(MakeTextView("")));
    CHECK(!Platform::IsValidContainerName(MakeTextView("../x")));
    CHECK(!Platform::IsValidContainerName(MakeTextView("-start")));
    CHECK(!Platform::IsValidContainerName(MakeTextView("has space")));
    char longName[140];
    memset(longName, 'a', sizeof(longName) - 1);
    longName[sizeof(longName) - 1] = '\0';
    longName[128] = '\0';
    CHECK(Platform::IsValidContainerName(MakeTextView(longName)));
    longName[128] = 'a';
    longName[129] = '\0';
    CHECK(!Platform::IsValidContainerName(MakeTextView(longName)));
}

TEST_CASE(DockerClientContentLengthReply)
{
    TestServer server;
    CHECK(StartServer(server, SendAllAtOnce, REPLY_CONTENT_LENGTH, strlen(REPLY_CONTENT_LENGTH)));
    Arena arena(TEST_ARENA_CHUNK_BYTES, TEST_ARENA_MAX_BYTES);
    DockerResponse response;
    const Status status = RequestDocker(arena, server.socketPath, "GET", "/containers/json", 4096, MakeDeadline(), response);
    CHECK(status.IsOk());
    CHECK_INT(200, response.statusCode);
    CHECK(!response.isChunked);
    CHECK(!response.isTruncated);
    CHECK_TEXT("hello", response.body.data);
    CHECK_UINT(5, response.body.length);

    char requestLine[256];
    CHECK(ReadRecordedRequest(server, requestLine, sizeof(requestLine)));
    CHECK_TEXT("GET /containers/json HTTP/1.1", requestLine);
    StopServer(server);
}

TEST_CASE(DockerClientTwoHeaderFields)
{
    TestServer server;
    CHECK(StartServer(server, SendAllAtOnce, REPLY_TWO_HEADERS, strlen(REPLY_TWO_HEADERS)));
    Arena arena(TEST_ARENA_CHUNK_BYTES, TEST_ARENA_MAX_BYTES);
    DockerResponse response;
    const Status status = RequestDocker(arena, server.socketPath, "GET", "/containers/json", 4096, MakeDeadline(), response);
    CHECK(status.IsOk());
    CHECK_INT(200, response.statusCode);
    CHECK(!response.isChunked);
    CHECK(!response.isTruncated);
    CHECK_TEXT("hello", response.body.data);
    CHECK_UINT(5, response.body.length);
    StopServer(server);
}

TEST_CASE(DockerClientChunkedOneByteAtATime)
{
    TestServer server;
    CHECK(StartServer(server, SendOneByteAtATime, REPLY_CHUNKED, strlen(REPLY_CHUNKED)));
    Arena arena(TEST_ARENA_CHUNK_BYTES, TEST_ARENA_MAX_BYTES);
    DockerResponse response;
    const Status status = RequestDocker(arena, server.socketPath, "GET", "/containers/json", 4096, MakeDeadline(), response);
    CHECK(status.IsOk());
    CHECK_INT(200, response.statusCode);
    CHECK(response.isChunked);
    CHECK(!response.isTruncated);
    CHECK_TEXT("hello world", response.body.data);
    CHECK_UINT(11, response.body.length);
    StopServer(server);
}

TEST_CASE(DockerClientNoContentReply)
{
    TestServer server;
    CHECK(StartServer(server, SendAllAtOnce, REPLY_NO_CONTENT, strlen(REPLY_NO_CONTENT)));
    Arena arena(TEST_ARENA_CHUNK_BYTES, TEST_ARENA_MAX_BYTES);
    DockerResponse response;
    const Status status = RequestDocker(arena, server.socketPath, "POST", "/containers/web1/start", 4096, MakeDeadline(), response);
    CHECK(status.IsOk());
    CHECK_INT(204, response.statusCode);
    CHECK_UINT(0, response.body.length);
    char requestLine[256];
    CHECK(ReadRecordedRequest(server, requestLine, sizeof(requestLine)));
    CHECK_TEXT("POST /containers/web1/start HTTP/1.1", requestLine);
    StopServer(server);
}

TEST_CASE(DockerClientNotFoundReply)
{
    TestServer server;
    CHECK(StartServer(server, SendAllAtOnce, REPLY_NOT_FOUND, strlen(REPLY_NOT_FOUND)));
    Arena arena(TEST_ARENA_CHUNK_BYTES, TEST_ARENA_MAX_BYTES);
    DockerResponse response;
    const Status status = RequestDocker(arena, server.socketPath, "GET", "/containers/web1/json", 4096, MakeDeadline(), response);
    CHECK(status.IsOk());
    CHECK_INT(404, response.statusCode);
    CHECK_TEXT("{}", response.body.data);
    StopServer(server);
}

TEST_CASE(DockerClientBodyUntilClose)
{
    TestServer server;
    CHECK(StartServer(server, SendAllAtOnce, REPLY_BODY_TO_CLOSE, strlen(REPLY_BODY_TO_CLOSE)));
    Arena arena(TEST_ARENA_CHUNK_BYTES, TEST_ARENA_MAX_BYTES);
    DockerResponse response;
    const Status status = RequestDocker(arena, server.socketPath, "GET", "/containers/json", 4096, MakeDeadline(), response);
    CHECK(status.IsOk());
    CHECK_INT(200, response.statusCode);
    CHECK_TEXT("close body", response.body.data);
    CHECK_UINT(10, response.body.length);
    StopServer(server);
}

TEST_CASE(DockerClientIncompleteHeader)
{
    TestServer server;
    CHECK(StartServer(server, SendAllAtOnce, REPLY_INCOMPLETE_HEADER, strlen(REPLY_INCOMPLETE_HEADER)));
    Arena arena(TEST_ARENA_CHUNK_BYTES, TEST_ARENA_MAX_BYTES);
    DockerResponse response;
    const Status status = RequestDocker(arena, server.socketPath, "GET", "/containers/json", 4096, MakeDeadline(), response);
    CHECK(status.code == StatusCode::INTERNAL);
    CHECK_TEXT("unexpected docker reply", status.message);
    StopServer(server);
}

TEST_CASE(DockerClientBadChunkSize)
{
    TestServer server;
    CHECK(StartServer(server, SendAllAtOnce, REPLY_BAD_CHUNK, strlen(REPLY_BAD_CHUNK)));
    Arena arena(TEST_ARENA_CHUNK_BYTES, TEST_ARENA_MAX_BYTES);
    DockerResponse response;
    const Status status = RequestDocker(arena, server.socketPath, "GET", "/containers/json", 4096, MakeDeadline(), response);
    CHECK(status.code == StatusCode::INTERNAL);
    CHECK_TEXT("unexpected docker reply", status.message);
    StopServer(server);
}

TEST_CASE(DockerClientTimeout)
{
    TestServer server;
    CHECK(StartServer(server, nullptr, nullptr, 0));
    Arena arena(TEST_ARENA_CHUNK_BYTES, TEST_ARENA_MAX_BYTES);
    DockerResponse response;
    const int64_t deadlineMs = System::MonotonicMs() + 200;
    const Status status = RequestDocker(arena, server.socketPath, "GET", "/containers/json", 4096, deadlineMs, response);
    CHECK(status.code == StatusCode::TIMED_OUT);
    CHECK_TEXT("docker did not answer in time", status.message);
    StopServer(server);
}

TEST_CASE(DockerClientTruncatedBody)
{
    TestServer server;
    CHECK(StartServer(server, SendAllAtOnce, REPLY_LONG_BODY, strlen(REPLY_LONG_BODY)));
    Arena arena(TEST_ARENA_CHUNK_BYTES, TEST_ARENA_MAX_BYTES);
    DockerResponse response;
    const Status status = RequestDocker(arena, server.socketPath, "GET", "/containers/json", 10, MakeDeadline(), response);
    CHECK(status.IsOk());
    CHECK(response.isTruncated);
    CHECK_UINT(10, response.body.length);
    CHECK_TEXT("0123456789", response.body.data);
    StopServer(server);
}

TEST_CASE(DockerClientParseContainers)
{
    const char* json = "["
        "{\"Id\":\"0123456789abcdef\",\"Names\":[\"/web1\"],\"Image\":\"nginx:latest\",\"State\":\"running\","
        "\"Status\":\"Up 2 hours\",\"Created\":1700000000,"
        "\"Labels\":{\"password\":\"FakeSecretValue123\"},"
        "\"Ports\":[{\"IP\":\"0.0.0.0\",\"PrivatePort\":80,\"PublicPort\":80,\"Type\":\"tcp\"},"
        "{\"IP\":\"::\",\"PrivatePort\":80,\"PublicPort\":80,\"Type\":\"tcp\"},"
        "{\"PrivatePort\":9000,\"Type\":\"tcp\"}]},"
        "{\"Id\":\"abcdef0123456789\",\"Names\":[],\"Image\":\"\",\"State\":\"exited\","
        "\"Status\":\"Exited (0)\",\"Created\":1700000100}"
        "]";
    Arena arena(TEST_ARENA_CHUNK_BYTES, TEST_ARENA_MAX_BYTES);
    Array<ContainerInfo> containers(arena);
    const Status status = ParseContainers(arena, MakeTextView(json), containers);
    CHECK(status.IsOk());
    CHECK_UINT(2, containers.Count());
    if (containers.Count() != 2) {
        return;
    }
    const ContainerInfo& first = containers.At(0);
    CHECK_TEXT("0123456789ab", first.id.data);
    CHECK_UINT(12, first.id.length);
    CHECK_TEXT("web1", first.name.data);
    CHECK_TEXT("nginx:latest", first.image.data);
    CHECK_TEXT("running", first.state.data);
    CHECK_TEXT("Up 2 hours", first.status.data);
    CHECK_INT(1700000000, first.createdAt);
    CHECK_UINT(3, first.portCount);
    if (first.portCount == 3) {
        CHECK_TEXT("0.0.0.0:80->80/tcp", first.ports[0].data);
        CHECK_TEXT("[::]:80->80/tcp", first.ports[1].data);
        CHECK_TEXT("9000/tcp", first.ports[2].data);
    }
    const ContainerInfo& second = containers.At(1);
    CHECK_TEXT("abcdef012345", second.id.data);
    CHECK_UINT(0, second.name.length);
    CHECK_UINT(0, second.portCount);
    CHECK_INT(1700000100, second.createdAt);

    // Labels 里的内容不能出现在结果里
    const TextView secret = MakeTextView("FakeSecretValue123");
    for (size_t index = 0; index < containers.Count(); ++index) {
        const ContainerInfo& item = containers.At(index);
        const TextView fields[5] = {item.id, item.name, item.image, item.state, item.status};
        for (size_t fieldIndex = 0; fieldIndex < 5; ++fieldIndex) {
            size_t found = 0;
            CHECK(!fields[fieldIndex].Find(secret, found));
        }
        for (size_t portIndex = 0; portIndex < item.portCount; ++portIndex) {
            size_t found = 0;
            CHECK(!item.ports[portIndex].Find(secret, found));
        }
    }

    // 根不是数组时返回 INTERNAL
    Array<ContainerInfo> other(arena);
    const Status badStatus = ParseContainers(arena, MakeTextView("{\"message\":\"x\"}"), other);
    CHECK(badStatus.code == StatusCode::INTERNAL);
    CHECK_TEXT("unexpected docker reply", badStatus.message);
}

TEST_CASE(DockerClientReadContainerLogsFrames)
{
    char payload[256];
    size_t used = 0;
    AppendFrame(payload, used, 1, "out\n");
    AppendFrame(payload, used, 2, "err\n");
    char reply[512];
    const int headerWritten = snprintf(reply, sizeof(reply), "HTTP/1.1 200 OK\r\nContent-Length: %u\r\n\r\n", static_cast<unsigned int>(used));
    CHECK(headerWritten > 0);
    if (headerWritten <= 0) {
        return;
    }
    size_t replyBytes = static_cast<size_t>(headerWritten);
    memcpy(reply + replyBytes, payload, used);
    replyBytes += used;

    TestServer server;
    CHECK(StartServer(server, SendAllAtOnce, reply, replyBytes));
    Arena arena(TEST_ARENA_CHUNK_BYTES, TEST_ARENA_MAX_BYTES);
    TextView text = MakeTextView("");
    bool isTruncated = true;
    const Status status = ReadContainerLogs(arena, server.socketPath, MakeTextView("web1"), 50, MakeDeadline(), text, isTruncated);
    CHECK(status.IsOk());
    CHECK_TEXT("out\nerr\n", text.data);
    CHECK_UINT(8, text.length);
    CHECK(!isTruncated);

    char requestLine[256];
    CHECK(ReadRecordedRequest(server, requestLine, sizeof(requestLine)));
    CHECK_TEXT("GET /containers/web1/logs?stdout=1&stderr=1&timestamps=1&tail=50 HTTP/1.1", requestLine);
    StopServer(server);
}

TEST_CASE(DockerClientReadContainerLogsPlainText)
{
    const char* body = "plain line one\nplain line two\n";
    char reply[512];
    const int headerWritten = snprintf(reply, sizeof(reply), "HTTP/1.1 200 OK\r\nContent-Length: %u\r\n\r\n", static_cast<unsigned int>(strlen(body)));
    CHECK(headerWritten > 0);
    if (headerWritten <= 0) {
        return;
    }
    size_t replyBytes = static_cast<size_t>(headerWritten);
    memcpy(reply + replyBytes, body, strlen(body));
    replyBytes += strlen(body);

    TestServer server;
    CHECK(StartServer(server, SendAllAtOnce, reply, replyBytes));
    Arena arena(TEST_ARENA_CHUNK_BYTES, TEST_ARENA_MAX_BYTES);
    TextView text = MakeTextView("");
    bool isTruncated = true;
    const Status status = ReadContainerLogs(arena, server.socketPath, MakeTextView("web1"), 5, MakeDeadline(), text, isTruncated);
    CHECK(status.IsOk());
    CHECK_TEXT(body, text.data);
    CHECK_UINT(strlen(body), text.length);
    CHECK(!isTruncated);
    StopServer(server);
}

TEST_CASE(DockerClientReadContainerLogsIncompleteFrame)
{
    // 帧头声明 32 字节内容，实际只有 "partial"
    char payload[32];
    memset(payload, 0, sizeof(payload));
    payload[0] = 1;
    payload[7] = 32;
    memcpy(payload + 8, "partial", 7);
    const size_t payloadBytes = 8 + 7;
    char reply[512];
    const int headerWritten = snprintf(reply, sizeof(reply), "HTTP/1.1 200 OK\r\nContent-Length: %u\r\n\r\n", static_cast<unsigned int>(payloadBytes));
    CHECK(headerWritten > 0);
    if (headerWritten <= 0) {
        return;
    }
    size_t replyBytes = static_cast<size_t>(headerWritten);
    memcpy(reply + replyBytes, payload, payloadBytes);
    replyBytes += payloadBytes;

    TestServer server;
    CHECK(StartServer(server, SendAllAtOnce, reply, replyBytes));
    Arena arena(TEST_ARENA_CHUNK_BYTES, TEST_ARENA_MAX_BYTES);
    TextView text = MakeTextView("");
    bool isTruncated = true;
    const Status status = ReadContainerLogs(arena, server.socketPath, MakeTextView("web1"), 5, MakeDeadline(), text, isTruncated);
    CHECK(status.IsOk());
    CHECK_TEXT("partial", text.data);
    CHECK_UINT(7, text.length);
    StopServer(server);
}

TEST_CASE(DockerClientReadContainerLogsInvalidArguments)
{
    Arena arena(TEST_ARENA_CHUNK_BYTES, TEST_ARENA_MAX_BYTES);
    TextView text = MakeTextView("");
    bool isTruncated = false;
    Status status = ReadContainerLogs(arena, "/tmp/openwrt-mcp-no-such.sock", MakeTextView("web1"), 0, MakeDeadline(), text, isTruncated);
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    status = ReadContainerLogs(arena, "/tmp/openwrt-mcp-no-such.sock", MakeTextView("../x"), 5, MakeDeadline(), text, isTruncated);
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    status = ReadContainerLogs(arena, "/tmp/openwrt-mcp-no-such.sock", MakeTextView("web1"), 2001, MakeDeadline(), text, isTruncated);
    CHECK(status.code == StatusCode::INVALID_ARGUMENT);
}

TEST_CASE(DockerClientControlContainer)
{
    Arena arena(TEST_ARENA_CHUNK_BYTES, TEST_ARENA_MAX_BYTES);
    char requestLine[256];

    TestServer started;
    CHECK(StartServer(started, SendAllAtOnce, REPLY_NO_CONTENT, strlen(REPLY_NO_CONTENT)));
    bool changed = false;
    Status status = Platform::ControlContainer(arena, started.socketPath, MakeTextView("web1"), ContainerAction::START, MakeDeadline(), changed);
    CHECK(status.IsOk());
    CHECK(changed);
    CHECK(ReadRecordedRequest(started, requestLine, sizeof(requestLine)));
    CHECK_TEXT("POST /containers/web1/start HTTP/1.1", requestLine);
    StopServer(started);

    TestServer stopped;
    CHECK(StartServer(stopped, SendAllAtOnce, REPLY_NOT_MODIFIED, strlen(REPLY_NOT_MODIFIED)));
    changed = true;
    status = Platform::ControlContainer(arena, stopped.socketPath, MakeTextView("web1"), ContainerAction::STOP, MakeDeadline(), changed);
    CHECK(status.IsOk());
    CHECK(!changed);
    CHECK(ReadRecordedRequest(stopped, requestLine, sizeof(requestLine)));
    CHECK_TEXT("POST /containers/web1/stop?t=10 HTTP/1.1", requestLine);
    StopServer(stopped);

    TestServer missing;
    CHECK(StartServer(missing, SendAllAtOnce, REPLY_NOT_FOUND, strlen(REPLY_NOT_FOUND)));
    status = Platform::ControlContainer(arena, missing.socketPath, MakeTextView("web1"), ContainerAction::RESTART, MakeDeadline(), changed);
    CHECK(status.code == StatusCode::NOT_FOUND);
    CHECK_TEXT("container not found", status.message);
    CHECK(ReadRecordedRequest(missing, requestLine, sizeof(requestLine)));
    CHECK_TEXT("POST /containers/web1/restart?t=10 HTTP/1.1", requestLine);
    StopServer(missing);
}

TEST_CASE(DockerClientListContainers)
{
    const char* body = "[]";
    char reply[256];
    const int headerWritten = snprintf(reply, sizeof(reply), "HTTP/1.1 200 OK\r\nContent-Length: %u\r\n\r\n%s", static_cast<unsigned int>(strlen(body)), body);
    CHECK(headerWritten > 0);
    if (headerWritten <= 0) {
        return;
    }
    TestServer server;
    CHECK(StartServer(server, SendAllAtOnce, reply, static_cast<size_t>(headerWritten)));
    Arena arena(TEST_ARENA_CHUNK_BYTES, TEST_ARENA_MAX_BYTES);
    Array<ContainerInfo> containers(arena);
    const Status status = Platform::ListContainers(arena, server.socketPath, true, MakeDeadline(), containers);
    CHECK(status.IsOk());
    CHECK_UINT(0, containers.Count());
    char requestLine[256];
    CHECK(ReadRecordedRequest(server, requestLine, sizeof(requestLine)));
    CHECK_TEXT("GET /containers/json?all=1 HTTP/1.1", requestLine);
    StopServer(server);
}
