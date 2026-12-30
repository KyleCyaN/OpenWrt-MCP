// Docker 本地接口客户端实现：连接本地套接字，用固定状态机解析 HTTP 回答。
// SPDX-License-Identifier: GPL-3.0-only

#include "Platform/DockerClient.h"

#include "Base/TextBuffer.h"
#include "Json/JsonValue.h"
#include "System/Clock.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

namespace Platform {

const char* const DOCKER_SOCKET_PATH = "/var/run/docker.sock";

namespace {
// 请求与回答的大小上限
const size_t MAX_PATH_BYTES = 1024;
const size_t MAX_HEADER_BYTES = 16384;
const size_t MAX_CONTAINERS = 500;
const size_t MAX_PORTS = 64;
const size_t MAX_ID_CHARS = 12;
const size_t MAX_CONTAINER_NAME_BYTES = 128;
const size_t MAX_LOG_LINES = 2000;
const size_t MAX_LIST_BODY_BYTES = 4194304;
const size_t MAX_LOG_BODY_BYTES = 1048576;
const size_t MAX_ACTION_BODY_BYTES = 65536;

// 状态行、头部字段、块长度与尾部字段的行长度上限
const size_t MAX_STATUS_LINE_BYTES = 4096;
const size_t MAX_HEADER_LINE_BYTES = 8192;
const size_t MAX_CHUNK_LINE_BYTES = 1024;
const size_t MAX_TRAILER_LINE_BYTES = 4096;

// 块长度的十六进制位数上限
const size_t MAX_CHUNK_DIGITS = 8;

// 连接阶段的等待毫秒数与单次 poll 的毫秒上限
const int CONNECT_WAIT_MS = 50;
const int64_t MAX_POLL_WAIT_MS = 2147483647;

// 单次发送的字节数与接收缓冲大小
const size_t WRITE_CHUNK_BYTES = 4096;
const size_t RECEIVE_BUFFER_BYTES = 16384;

// 各文本缓冲的容量
const size_t REQUEST_BUFFER_BYTES = 2048;
const size_t PATH_BUFFER_BYTES = 512;
const size_t PORT_BUFFER_BYTES = 128;

// 协议与请求文本的固定片段
const char* const METHOD_GET = "GET";
const char* const METHOD_POST = "POST";
const char* const SPACE_TEXT = " ";
const char* const REQUEST_HEADER_TAIL = " HTTP/1.1\r\nHost: docker\r\nConnection: close\r\n";
const char* const CONTENT_LENGTH_LINE = "Content-Length: 0\r\n";
const char* const REQUEST_FOOTER = "\r\n";
const char* const STATUS_PREFIX = "HTTP/1.";
const char* const HEADER_SEPARATOR = ":";
const char* const HEADER_COMMA = ",";
const char* const CHUNK_EXTENSION_SEPARATOR = ";";
const char* const HEADER_NAME_CONTENT_LENGTH = "content-length";
const char* const HEADER_NAME_TRANSFER_ENCODING = "transfer-encoding";
const char* const HEADER_NAME_CHUNKED = "chunked";

// 接口路径与动作后缀
const char* const LIST_PATH_STOPPED = "/containers/json?all=0";
const char* const LIST_PATH_ALL = "/containers/json?all=1";
const char* const CONTAINER_PATH_PREFIX = "/containers/";
const char* const LOGS_PATH_SUFFIX = "/logs?stdout=1&stderr=1&timestamps=1&tail=";
const char* const ACTION_START_PATH = "/start";
const char* const ACTION_STOP_PATH = "/stop?t=10";
const char* const ACTION_RESTART_PATH = "/restart?t=10";

// 容器列表 JSON 的字段名
const char* const FIELD_ID = "Id";
const char* const FIELD_NAMES = "Names";
const char* const FIELD_IMAGE = "Image";
const char* const FIELD_STATE = "State";
const char* const FIELD_STATUS = "Status";
const char* const FIELD_CREATED = "Created";
const char* const FIELD_PORTS = "Ports";
const char* const FIELD_PUBLIC_PORT = "PublicPort";
const char* const FIELD_PRIVATE_PORT = "PrivatePort";
const char* const FIELD_TYPE = "Type";
const char* const FIELD_IP = "IP";

// 端口映射文本的固定片段
const char* const PORT_PUBLIC_SUFFIX = "->";
const char* const PORT_PRIVATE_PREFIX = "/";
const char* const PORT_HOST_IP_SUFFIX = ":";
const char* const IPV6_OPEN = "[";
const char* const IPV6_CLOSE = "]";

// 容器日志帧头的长度与标准错误帧类型
const size_t FRAME_HEADER_BYTES = 8;
const unsigned char FRAME_STDERR = 2;

// HTTP 状态码
const int HTTP_OK = 200;
const int HTTP_NO_CONTENT = 204;
const int HTTP_NOT_MODIFIED = 304;
const int HTTP_NOT_FOUND = 404;

// 结果说明文本
const char* const INVALID_DOCKER_REQUEST_MESSAGE = "invalid docker request";
const char* const INVALID_CONTAINER_NAME_MESSAGE = "invalid container name";
const char* const INVALID_LOG_LINES_MESSAGE = "invalid log lines";
const char* const CANNOT_CONNECT_MESSAGE = "cannot connect to docker";
const char* const UNEXPECTED_REPLY_MESSAGE = "unexpected docker reply";
const char* const DOCKER_TIMED_OUT_MESSAGE = "docker did not answer in time";
const char* const DOCKER_ERROR_MESSAGE = "docker returned an error";
const char* const CONTAINER_NOT_FOUND_MESSAGE = "container not found";
const char* const OUT_OF_MEMORY_MESSAGE = "out of request memory";

// 判断是否为 ASCII 字母或数字
bool IsAsciiAlphanumeric(unsigned char byte)
{
    return (byte >= '0' && byte <= '9') || (byte >= 'A' && byte <= 'Z') || (byte >= 'a' && byte <= 'z');
}

// 判断是否为十进制数字
bool IsDecimalDigit(unsigned char byte)
{
    return byte >= '0' && byte <= '9';
}

// 换算十六进制数字的数值，不是十六进制数字时返回 false
bool HexDigitValue(unsigned char byte, size_t& value)
{
    if (byte >= '0' && byte <= '9') {
        value = static_cast<size_t>(byte - '0');
        return true;
    }
    if (byte >= 'a' && byte <= 'f') {
        value = static_cast<size_t>(byte - 'a' + 10);
        return true;
    }
    if (byte >= 'A' && byte <= 'F') {
        value = static_cast<size_t>(byte - 'A' + 10);
        return true;
    }
    return false;
}

// 判断请求路径是否合法：以 '/' 开头，长度不超过上限，全部字节在 0x21 到 0x7E 之间
bool IsValidRequestPath(Base::TextView path)
{
    if (path.length == 0 || path.length > MAX_PATH_BYTES || path.data == nullptr) {
        return false;
    }
    if (path.data[0] != '/') {
        return false;
    }
    for (size_t index = 0; index < path.length; ++index) {
        const unsigned char byte = static_cast<unsigned char>(path.data[index]);
        if (byte < 0x21 || byte > 0x7E) {
            return false;
        }
    }
    return true;
}

// 等待套接字就绪；返回 1 表示就绪，0 表示超时，-1 表示 poll 出错
int WaitForSocket(int socketDescriptor, short events, int64_t deadlineMs)
{
    for (;;) {
        const int64_t remaining = deadlineMs - System::MonotonicMs();
        if (remaining <= 0) {
            return 0;
        }
        // poll 的毫秒参数是 int，超过上限时按上限等待，下一轮继续检查期限
        const int64_t waitMs = remaining > MAX_POLL_WAIT_MS ? MAX_POLL_WAIT_MS : remaining;
        struct pollfd entry;
        entry.fd = socketDescriptor;
        entry.events = events;
        entry.revents = 0;
        const int ready = poll(&entry, 1, static_cast<int>(waitMs));
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (ready == 0) {
            continue;
        }
        // 错误或挂起也交给 send 或 recv 报告
        return 1;
    }
}

// 判断 errno 是否表示暂时没有进展
bool IsTemporaryErrno(int errorCode)
{
    return errorCode == EAGAIN || errorCode == EWOULDBLOCK || errorCode == EINTR;
}

// 判断字段行是否合法，并拆出名字和去掉两端空白的值
bool SplitHeaderLine(Base::TextView line, Base::TextView& name, Base::TextView& value)
{
    size_t separatorPosition = 0;
    if (!line.Find(Base::TextView::FromCString(HEADER_SEPARATOR), separatorPosition)) {
        return false;
    }
    name = line.Slice(0, separatorPosition);
    if (name.length == 0) {
        return false;
    }
    for (size_t index = 0; index < name.length; ++index) {
        const unsigned char byte = static_cast<unsigned char>(name.data[index]);
        if (byte < 0x21 || byte > 0x7E) {
            return false;
        }
    }
    value = line.Slice(separatorPosition + 1, line.length - separatorPosition - 1).Trim();
    return true;
}

// 逐字节处理 HTTP 回答的状态机，正文写入 arena 上的文本缓冲
class ReplyParser {
public:
    // 构造状态机：正文上限为 maximumBodyBytes，结果写入 response
    ReplyParser(Base::Arena& requestArena, size_t maximumBodyBytes, DockerResponse& response);

    // 喂入收到的数据；返回 false 表示已经完成或者出错
    bool Feed(Base::TextView input);

    // 是否已经解析完整
    bool IsDone() const;

    // 解析失败时的结果；未失败返回成功
    Base::Status ErrorStatus() const;

    // 收到的正文
    Base::TextView BodyView() const;

    // 连接关闭时调用：读到连接关闭为止的正文在这里正常结束
    void FinishAtClose();

private:
    // 解析阶段
    enum class Stage {
        // 状态行
        STATUS_LINE,
        // 头部字段
        HEADER,
        // 按 Content-Length 读取正文
        BODY_LENGTH,
        // 读到连接关闭为止的正文
        BODY_CLOSE,
        // chunked 的块长度行
        CHUNK_SIZE,
        // chunked 的块数据
        CHUNK_DATA,
        // 块数据之后的 CRLF
        CHUNK_DATA_END,
        // chunked 的尾部字段
        TRAILER,
        // 完成
        DONE,
        // 失败
        FAILED
    };

    // 记录格式错误并进入失败阶段
    void Fail();

    // 判断正文还能不能再放字节；放不下时标记截断并进入完成阶段
    bool HasBodyRoom();

    // 追加正文的一个字节
    void AppendBodyByte(unsigned char byte);

    // 把字节放进行缓冲；超过行长度上限返回 false
    bool AppendLineByte(unsigned char byte, size_t limit);

    // 去掉行缓冲末尾的 CRLF，写入 lineBytes；缺少 CR 时返回 false
    bool FinishLine(size_t& lineBytes);

    // 处理状态行
    bool ParseStatusLine(Base::TextView statusLine);

    // 处理一个头部字段
    bool ParseHeaderLine(Base::TextView headerLine);

    // 头部结束之后按头部决定正文的读取方式；返回 false 表示不再需要继续喂入
    bool StartBody();

    // 处理块长度行
    bool ParseChunkSizeLine(Base::TextView sizeLine);

    // 处理尾部字段行
    void ParseTrailerLine(Base::TextView trailerLine);

    // 行缓冲，容量取各阶段行长度上限中的最大值
    char line[MAX_HEADER_LINE_BYTES];
    // 行缓冲里已有的字节数
    size_t lineLength;
    // 已处理的头部字节数
    size_t headerBytes;
    // 当前阶段
    Stage stage;
    // 解析失败时的结果
    Base::Status error;
    // 正文缓冲
    Base::TextBuffer body;
    // 正文上限
    size_t maximumBodyBytes;
    // 结果写到这里
    DockerResponse* response;
    // 是否见过 Content-Length
    bool hasContentLength;
    // Content-Length 的值
    uint64_t contentLength;
    // 还要读多少字节正文
    uint64_t remaining;
    // 当前块还要读多少字节
    uint64_t chunkRemaining;
};

ReplyParser::ReplyParser(Base::Arena& requestArena, size_t bodyLimit, DockerResponse& targetResponse)
    : body(requestArena, bodyLimit)
{
    lineLength = 0;
    headerBytes = 0;
    stage = Stage::STATUS_LINE;
    error = Base::Status::Ok();
    maximumBodyBytes = bodyLimit;
    response = &targetResponse;
    hasContentLength = false;
    contentLength = 0;
    remaining = 0;
    chunkRemaining = 0;
    targetResponse.statusCode = 0;
    targetResponse.isChunked = false;
    targetResponse.isTruncated = false;
    targetResponse.body.data = "";
    targetResponse.body.length = 0;
}

bool ReplyParser::Feed(Base::TextView input)
{
    if (input.data == nullptr) {
        return false;
    }
    for (size_t index = 0; index < input.length; ++index) {
        const unsigned char byte = static_cast<unsigned char>(input.data[index]);
        switch (stage) {
        case Stage::STATUS_LINE:
        case Stage::HEADER: {
            // 头部总字节数超过上限时认为格式错误
            if (headerBytes >= MAX_HEADER_BYTES) {
                Fail();
                return false;
            }
            const size_t limit = stage == Stage::STATUS_LINE ? MAX_STATUS_LINE_BYTES : MAX_HEADER_LINE_BYTES;
            if (!AppendLineByte(byte, limit)) {
                Fail();
                return false;
            }
            ++headerBytes;
            if (byte != '\n') {
                break;
            }
            size_t lineBytes = 0;
            if (!FinishLine(lineBytes)) {
                Fail();
                return false;
            }
            Base::TextView lineView;
            lineView.data = line;
            lineView.length = lineBytes;
            if (stage == Stage::STATUS_LINE) {
                if (!ParseStatusLine(lineView)) {
                    return false;
                }
                stage = Stage::HEADER;
                break;
            }
            // 空行表示头部结束
            if (lineBytes == 0) {
                if (!StartBody()) {
                    return false;
                }
                break;
            }
            if (!ParseHeaderLine(lineView)) {
                return false;
            }
            break;
        }
        case Stage::BODY_LENGTH: {
            if (!HasBodyRoom()) {
                return false;
            }
            AppendBodyByte(byte);
            if (stage == Stage::DONE || stage == Stage::FAILED) {
                return false;
            }
            --remaining;
            if (remaining == 0) {
                stage = Stage::DONE;
                return false;
            }
            break;
        }
        case Stage::BODY_CLOSE: {
            if (!HasBodyRoom()) {
                return false;
            }
            AppendBodyByte(byte);
            if (stage == Stage::DONE || stage == Stage::FAILED) {
                return false;
            }
            break;
        }
        case Stage::CHUNK_SIZE: {
            if (!AppendLineByte(byte, MAX_CHUNK_LINE_BYTES)) {
                Fail();
                return false;
            }
            if (byte != '\n') {
                break;
            }
            size_t lineBytes = 0;
            if (!FinishLine(lineBytes)) {
                Fail();
                return false;
            }
            Base::TextView lineView;
            lineView.data = line;
            lineView.length = lineBytes;
            if (!ParseChunkSizeLine(lineView)) {
                return false;
            }
            break;
        }
        case Stage::CHUNK_DATA: {
            if (!HasBodyRoom()) {
                return false;
            }
            AppendBodyByte(byte);
            if (stage == Stage::DONE || stage == Stage::FAILED) {
                return false;
            }
            --chunkRemaining;
            if (chunkRemaining == 0) {
                // 块数据之后必须是 CRLF
                lineLength = 0;
                stage = Stage::CHUNK_DATA_END;
            }
            break;
        }
        case Stage::CHUNK_DATA_END: {
            const char expected = lineLength == 0 ? '\r' : '\n';
            ++lineLength;
            if (static_cast<char>(byte) != expected) {
                Fail();
                return false;
            }
            if (lineLength == 2) {
                lineLength = 0;
                stage = Stage::CHUNK_SIZE;
            }
            break;
        }
        case Stage::TRAILER: {
            if (!AppendLineByte(byte, MAX_TRAILER_LINE_BYTES)) {
                Fail();
                return false;
            }
            if (byte != '\n') {
                break;
            }
            size_t lineBytes = 0;
            if (!FinishLine(lineBytes)) {
                Fail();
                return false;
            }
            // 空行表示 chunked 正文结束
            if (lineBytes == 0) {
                stage = Stage::DONE;
                return false;
            }
            Base::TextView lineView;
            lineView.data = line;
            lineView.length = lineBytes;
            ParseTrailerLine(lineView);
            break;
        }
        case Stage::DONE:
        case Stage::FAILED:
            return false;
        }
    }
    return stage != Stage::DONE && stage != Stage::FAILED;
}

bool ReplyParser::IsDone() const
{
    return stage == Stage::DONE;
}

Base::Status ReplyParser::ErrorStatus() const
{
    return error;
}

Base::TextView ReplyParser::BodyView() const
{
    return body.View();
}

void ReplyParser::FinishAtClose()
{
    if (stage == Stage::BODY_CLOSE) {
        stage = Stage::DONE;
    }
}

void ReplyParser::Fail()
{
    if (stage == Stage::FAILED) {
        return;
    }
    stage = Stage::FAILED;
    error = Base::Status::Fail(Base::StatusCode::INTERNAL, UNEXPECTED_REPLY_MESSAGE);
}

bool ReplyParser::HasBodyRoom()
{
    if (body.View().length < maximumBodyBytes) {
        return true;
    }
    response->isTruncated = true;
    stage = Stage::DONE;
    return false;
}

void ReplyParser::AppendBodyByte(unsigned char byte)
{
    const char character = static_cast<char>(byte);
    Base::TextView piece;
    piece.data = &character;
    piece.length = 1;
    const Base::Status appendStatus = body.Append(piece);
    if (!appendStatus.IsOk()) {
        if (appendStatus.code == Base::StatusCode::TOO_LARGE) {
            // 达到上限，后面的字节不再读取
            response->isTruncated = true;
            stage = Stage::DONE;
            return;
        }
        Fail();
    }
}

bool ReplyParser::AppendLineByte(unsigned char byte, size_t limit)
{
    if (lineLength >= limit) {
        return false;
    }
    line[lineLength] = static_cast<char>(byte);
    ++lineLength;
    return true;
}

bool ReplyParser::FinishLine(size_t& lineBytes)
{
    if (lineLength < 2 || line[lineLength - 2] != '\r') {
        return false;
    }
    lineBytes = lineLength - 2;
    // 下一行从行缓冲的开头重新写起
    lineLength = 0;
    return true;
}

bool ReplyParser::ParseStatusLine(Base::TextView statusLine)
{
    if (!statusLine.StartsWith(Base::TextView::FromCString(STATUS_PREFIX))) {
        Fail();
        return false;
    }
    // "HTTP/1." 之后是版本号的一个字符，然后是一个空格和三位状态码
    const size_t codeStart = strlen(STATUS_PREFIX) + 2;
    if (statusLine.length < codeStart + 3) {
        Fail();
        return false;
    }
    if (statusLine.data[codeStart - 1] != ' ') {
        Fail();
        return false;
    }
    int statusCode = 0;
    for (size_t index = 0; index < 3; ++index) {
        const unsigned char digit = static_cast<unsigned char>(statusLine.data[codeStart + index]);
        if (!IsDecimalDigit(digit)) {
            Fail();
            return false;
        }
        statusCode = statusCode * 10 + static_cast<int>(digit - '0');
    }
    // 状态码后面只能是行尾或者空格
    if (statusLine.length > codeStart + 3 && statusLine.data[codeStart + 3] != ' ') {
        Fail();
        return false;
    }
    response->statusCode = statusCode;
    return true;
}

bool ReplyParser::ParseHeaderLine(Base::TextView headerLine)
{
    Base::TextView name;
    Base::TextView value;
    if (!SplitHeaderLine(headerLine, name, value)) {
        Fail();
        return false;
    }
    if (name.EqualsIgnoreCase(Base::TextView::FromCString(HEADER_NAME_CONTENT_LENGTH))) {
        // 多个值用逗号合并时只看第一个
        Base::TextView contentValue = value;
        size_t commaPosition = 0;
        if (contentValue.Find(Base::TextView::FromCString(HEADER_COMMA), commaPosition)) {
            contentValue = contentValue.Slice(0, commaPosition).Trim();
        }
        uint64_t parsed = 0;
        if (!contentValue.ParseUint64(parsed)) {
            Fail();
            return false;
        }
        if (hasContentLength && parsed != contentLength) {
            Fail();
            return false;
        }
        hasContentLength = true;
        contentLength = parsed;
    } else if (name.EqualsIgnoreCase(Base::TextView::FromCString(HEADER_NAME_TRANSFER_ENCODING))) {
        // 只支持 chunked 编码
        if (!value.EqualsIgnoreCase(Base::TextView::FromCString(HEADER_NAME_CHUNKED))) {
            Fail();
            return false;
        }
        response->isChunked = true;
    }
    return true;
}

bool ReplyParser::StartBody()
{
    // 204 和 304 没有正文
    if (response->statusCode == HTTP_NO_CONTENT || response->statusCode == HTTP_NOT_MODIFIED) {
        stage = Stage::DONE;
        return false;
    }
    if (response->isChunked) {
        lineLength = 0;
        stage = Stage::CHUNK_SIZE;
        return true;
    }
    if (hasContentLength) {
        if (contentLength == 0) {
            stage = Stage::DONE;
            return false;
        }
        remaining = contentLength;
        stage = Stage::BODY_LENGTH;
        return true;
    }
    stage = Stage::BODY_CLOSE;
    return true;
}

bool ReplyParser::ParseChunkSizeLine(Base::TextView sizeLine)
{
    // 忽略 ';' 之后的扩展
    Base::TextView sizeText = sizeLine;
    size_t extensionPosition = 0;
    if (sizeText.Find(Base::TextView::FromCString(CHUNK_EXTENSION_SEPARATOR), extensionPosition)) {
        sizeText = sizeText.Slice(0, extensionPosition);
    }
    sizeText = sizeText.Trim();
    if (sizeText.length == 0 || sizeText.length > MAX_CHUNK_DIGITS) {
        Fail();
        return false;
    }
    uint64_t chunkSize = 0;
    for (size_t index = 0; index < sizeText.length; ++index) {
        size_t digitValue = 0;
        if (!HexDigitValue(static_cast<unsigned char>(sizeText.data[index]), digitValue)) {
            Fail();
            return false;
        }
        // 最多 8 位十六进制，乘 16 不会溢出 uint64
        chunkSize = chunkSize * 16 + static_cast<uint64_t>(digitValue);
    }
    lineLength = 0;
    if (chunkSize == 0) {
        // 长度为 0 的块结束正文，后面是尾部字段
        stage = Stage::TRAILER;
        return true;
    }
    chunkRemaining = chunkSize;
    stage = Stage::CHUNK_DATA;
    return true;
}

void ReplyParser::ParseTrailerLine(Base::TextView trailerLine)
{
    // 尾部字段的内容用不到，只检查格式
    Base::TextView name;
    Base::TextView value;
    if (!SplitHeaderLine(trailerLine, name, value)) {
        Fail();
    }
}

// 发送整个请求文本；超时返回 false 并标记 isTimedOut
bool SendAll(int socketDescriptor, Base::TextView text, int64_t deadlineMs, bool& isTimedOut)
{
    isTimedOut = false;
    size_t sent = 0;
    while (sent < text.length) {
        const size_t remainingBytes = text.length - sent;
        const size_t chunkBytes = remainingBytes > WRITE_CHUNK_BYTES ? WRITE_CHUNK_BYTES : remainingBytes;
        const ssize_t sentCount = send(socketDescriptor, text.data + sent, chunkBytes, MSG_NOSIGNAL);
        if (sentCount < 0) {
            const int errorCode = errno;
            if (!IsTemporaryErrno(errorCode)) {
                return false;
            }
            if (errorCode != EINTR) {
                const int waitResult = WaitForSocket(socketDescriptor, POLLOUT, deadlineMs);
                if (waitResult <= 0) {
                    isTimedOut = waitResult == 0;
                    return false;
                }
            }
            continue;
        }
        if (sentCount == 0) {
            return false;
        }
        sent += static_cast<size_t>(sentCount);
    }
    return true;
}

// 拼出容器接口的路径：前缀加名字加后缀
bool BuildContainerPath(Base::Arena& arena, Base::TextView container, const char* suffix, Base::TextView& path)
{
    Base::TextBuffer pathBuffer(arena, PATH_BUFFER_BYTES);
    Base::Status pathStatus = pathBuffer.Append(Base::TextView::FromCString(CONTAINER_PATH_PREFIX));
    if (pathStatus.IsOk()) {
        pathStatus = pathBuffer.Append(container);
    }
    if (pathStatus.IsOk()) {
        pathStatus = pathBuffer.Append(Base::TextView::FromCString(suffix));
    }
    if (!pathStatus.IsOk()) {
        return false;
    }
    const char* pathText = nullptr;
    const Base::Status cStringStatus = pathBuffer.ToCString(pathText);
    if (!cStringStatus.IsOk()) {
        return false;
    }
    path = Base::TextView::FromCString(pathText);
    return true;
}

// 在 arena 上复制文本；source 为空时得到空文本
bool CopyText(Base::Arena& arena, Base::TextView source, Base::TextView& target)
{
    target.data = "";
    target.length = 0;
    if (source.length == 0) {
        return true;
    }
    char* copy = static_cast<char*>(arena.Allocate(source.length + 1, 1));
    if (copy == nullptr) {
        return false;
    }
    memcpy(copy, source.data, source.length);
    copy[source.length] = '\0';
    target.data = copy;
    target.length = source.length;
    return true;
}

// 取对象的文本成员，缺失或者不是文本时返回空文本视图
Base::TextView ReadTextMember(const Json::JsonValue& object, const char* name)
{
    Json::JsonValue member;
    if (!object.FindMember(name, member)) {
        return Base::TextView::FromCString("");
    }
    Base::TextView text;
    if (!member.GetText(text)) {
        return Base::TextView::FromCString("");
    }
    return text;
}

// 取对象的整数成员，缺失或者不是整数时返回 false
bool ReadInt64Member(const Json::JsonValue& object, const char* name, int64_t& value)
{
    Json::JsonValue member;
    if (!object.FindMember(name, member)) {
        return false;
    }
    return member.GetInt64(value);
}

// 在文本缓冲末尾追加一段固定文本，失败时记录状态
void AppendPiece(Base::TextBuffer& buffer, Base::TextView piece, Base::Status& status)
{
    if (!status.IsOk()) {
        return;
    }
    status = buffer.Append(piece);
}

// 在文本缓冲末尾追加一个整数，失败时记录状态
void AppendInt(Base::TextBuffer& buffer, int64_t value, Base::Status& status)
{
    if (!status.IsOk()) {
        return;
    }
    status = buffer.AppendInt64(value);
}

// 把一个端口映射写成文本；返回 false 表示数据不对或者内存不足
bool AppendPortText(Base::TextBuffer& buffer, const Json::JsonValue& port, bool& isOutOfMemory)
{
    isOutOfMemory = false;
    int64_t privatePort = 0;
    int64_t publicPort = 0;
    const bool hasPrivate = ReadInt64Member(port, FIELD_PRIVATE_PORT, privatePort);
    const bool hasPublic = ReadInt64Member(port, FIELD_PUBLIC_PORT, publicPort);
    // 两个端口都没有就没有可写的内容
    if (!hasPrivate && !hasPublic) {
        return false;
    }
    const Base::TextView portType = ReadTextMember(port, FIELD_TYPE);
    Base::Status status = Base::Status::Ok();
    // 有 PublicPort 时写 "<IP>:<PublicPort>->"，IPv6 地址加方括号
    if (hasPublic) {
        const Base::TextView address = ReadTextMember(port, FIELD_IP);
        // 地址里含有 ':' 且不是以 '[' 开头时是 IPv6，写出方括号
        size_t colonPosition = 0;
        const bool isIpv6 = address.length > 0 && address.data[0] != '[' && address.Find(Base::TextView::FromCString(PORT_HOST_IP_SUFFIX), colonPosition);
        if (isIpv6) {
            AppendPiece(buffer, Base::TextView::FromCString(IPV6_OPEN), status);
        }
        AppendPiece(buffer, address, status);
        if (isIpv6) {
            AppendPiece(buffer, Base::TextView::FromCString(IPV6_CLOSE), status);
        }
        AppendPiece(buffer, Base::TextView::FromCString(PORT_HOST_IP_SUFFIX), status);
        AppendInt(buffer, publicPort, status);
        AppendPiece(buffer, Base::TextView::FromCString(PORT_PUBLIC_SUFFIX), status);
    }
    if (hasPrivate) {
        AppendInt(buffer, privatePort, status);
    }
    if (portType.length > 0) {
        AppendPiece(buffer, Base::TextView::FromCString(PORT_PRIVATE_PREFIX), status);
        AppendPiece(buffer, portType, status);
    }
    if (!status.IsOk()) {
        isOutOfMemory = status.code == Base::StatusCode::UNAVAILABLE;
        return false;
    }
    return true;
}

// 把一段日志内容追加到输出；返回 false 表示截断或者内存不足
bool AppendLogBytes(Base::TextView bytes, Base::TextBuffer& output, bool& isTruncated, bool& isOutOfMemory)
{
    isOutOfMemory = false;
    if (bytes.length == 0) {
        return true;
    }
    const Base::Status status = output.Append(bytes);
    if (!status.IsOk()) {
        if (status.code == Base::StatusCode::TOO_LARGE) {
            isTruncated = true;
        } else {
            isOutOfMemory = true;
        }
        return false;
    }
    return true;
}
}

bool IsDockerAvailable(const char* socketPath)
{
    if (socketPath == nullptr || socketPath[0] == '\0') {
        return false;
    }
    struct stat fileInfo;
    if (stat(socketPath, &fileInfo) != 0) {
        return false;
    }
    return S_ISSOCK(fileInfo.st_mode);
}

bool IsValidContainerName(Base::TextView name)
{
    if (name.length == 0 || name.length > MAX_CONTAINER_NAME_BYTES || name.data == nullptr) {
        return false;
    }
    if (!IsAsciiAlphanumeric(static_cast<unsigned char>(name.data[0]))) {
        return false;
    }
    for (size_t index = 1; index < name.length; ++index) {
        const unsigned char byte = static_cast<unsigned char>(name.data[index]);
        if (!IsAsciiAlphanumeric(byte) && byte != '_' && byte != '.' && byte != '-') {
            return false;
        }
    }
    return true;
}

Base::Status RequestDocker(Base::Arena& arena, const char* socketPath, const char* method, const char* path, size_t maximumBodyBytes, int64_t deadlineMs, DockerResponse& response)
{
    if (method == nullptr || path == nullptr || socketPath == nullptr) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_DOCKER_REQUEST_MESSAGE);
    }
    const Base::TextView methodView = Base::TextView::FromCString(method);
    const bool isPost = methodView.Equals(Base::TextView::FromCString(METHOD_POST));
    if (!isPost && !methodView.Equals(Base::TextView::FromCString(METHOD_GET))) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_DOCKER_REQUEST_MESSAGE);
    }
    const Base::TextView pathView = Base::TextView::FromCString(path);
    if (!IsValidRequestPath(pathView)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_DOCKER_REQUEST_MESSAGE);
    }
    // 路径必须能装进 sun_path
    struct sockaddr_un address;
    if (strlen(socketPath) >= sizeof(address.sun_path)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_DOCKER_REQUEST_MESSAGE);
    }
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    const size_t socketPathLength = strlen(socketPath);
    memcpy(address.sun_path, socketPath, socketPathLength + 1);

    // 拼出请求文本
    Base::TextBuffer request(arena, REQUEST_BUFFER_BYTES);
    Base::Status appendStatus = request.Append(methodView);
    AppendPiece(request, Base::TextView::FromCString(SPACE_TEXT), appendStatus);
    AppendPiece(request, pathView, appendStatus);
    AppendPiece(request, Base::TextView::FromCString(REQUEST_HEADER_TAIL), appendStatus);
    if (isPost) {
        AppendPiece(request, Base::TextView::FromCString(CONTENT_LENGTH_LINE), appendStatus);
    }
    AppendPiece(request, Base::TextView::FromCString(REQUEST_FOOTER), appendStatus);
    if (!appendStatus.IsOk()) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
    }

    // 建立非阻塞的本地套接字
    const int socketDescriptor = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (socketDescriptor < 0) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_CONNECT_MESSAGE);
    }

    // 连接：EAGAIN 时等待 50 毫秒再试，直到期限
    for (;;) {
        if (connect(socketDescriptor, reinterpret_cast<const struct sockaddr*>(&address), static_cast<socklen_t>(sizeof(address))) == 0) {
            break;
        }
        const int connectError = errno;
        if (connectError == EINTR) {
            continue;
        }
        if (connectError != EAGAIN) {
            close(socketDescriptor);
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_CONNECT_MESSAGE);
        }
        const int64_t remainingMs = deadlineMs - System::MonotonicMs();
        if (remainingMs <= 0) {
            close(socketDescriptor);
            return Base::Status::Fail(Base::StatusCode::TIMED_OUT, DOCKER_TIMED_OUT_MESSAGE);
        }
        const int64_t waitMs = remainingMs < CONNECT_WAIT_MS ? remainingMs : CONNECT_WAIT_MS;
        // 套接字还没有连上，不能等它的 POLLOUT，直接睡一小段时间
        const int pollReady = poll(nullptr, 0, static_cast<int>(waitMs));
        if (pollReady < 0 && errno != EINTR) {
            close(socketDescriptor);
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_CONNECT_MESSAGE);
        }
    }

    // 发送请求
    bool sendTimedOut = false;
    if (!SendAll(socketDescriptor, request.View(), deadlineMs, sendTimedOut)) {
        close(socketDescriptor);
        if (sendTimedOut) {
            return Base::Status::Fail(Base::StatusCode::TIMED_OUT, DOCKER_TIMED_OUT_MESSAGE);
        }
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_CONNECT_MESSAGE);
    }

    // 接收回答
    ReplyParser parser(arena, maximumBodyBytes, response);
    char receiveBuffer[RECEIVE_BUFFER_BYTES];
    for (;;) {
        if (parser.IsDone()) {
            break;
        }
        const int waitResult = WaitForSocket(socketDescriptor, POLLIN, deadlineMs);
        if (waitResult <= 0) {
            close(socketDescriptor);
            if (waitResult < 0) {
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_CONNECT_MESSAGE);
            }
            return Base::Status::Fail(Base::StatusCode::TIMED_OUT, DOCKER_TIMED_OUT_MESSAGE);
        }
        const ssize_t received = recv(socketDescriptor, receiveBuffer, sizeof(receiveBuffer), 0);
        if (received < 0) {
            if (IsTemporaryErrno(errno)) {
                continue;
            }
            close(socketDescriptor);
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, CANNOT_CONNECT_MESSAGE);
        }
        if (received == 0) {
            // 连接关闭：读到连接关闭为止的正文在这里正常结束
            parser.FinishAtClose();
            break;
        }
        Base::TextView input;
        input.data = receiveBuffer;
        input.length = static_cast<size_t>(received);
        if (!parser.Feed(input)) {
            break;
        }
    }
    close(socketDescriptor);

    if (!parser.IsDone()) {
        const Base::Status parserError = parser.ErrorStatus();
        if (!parserError.IsOk()) {
            return parserError;
        }
        return Base::Status::Fail(Base::StatusCode::INTERNAL, UNEXPECTED_REPLY_MESSAGE);
    }
    // 把正文复制到 arena，视图在整个请求期间有效
    Base::TextView bodyView = parser.BodyView();
    response.body.data = "";
    response.body.length = 0;
    if (bodyView.length > 0) {
        char* bodyCopy = static_cast<char*>(arena.Allocate(bodyView.length + 1, 1));
        if (bodyCopy == nullptr) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
        memcpy(bodyCopy, bodyView.data, bodyView.length);
        bodyCopy[bodyView.length] = '\0';
        response.body.data = bodyCopy;
        response.body.length = bodyView.length;
    }
    return Base::Status::Ok();
}

Base::Status ParseContainers(Base::Arena& arena, Base::TextView bodyJson, Base::Array<ContainerInfo>& containers)
{
    Json::JsonDocument document;
    const Base::Status parseStatus = document.Parse(bodyJson);
    if (!parseStatus.IsOk()) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, UNEXPECTED_REPLY_MESSAGE);
    }
    const Json::JsonValue root = document.Root();
    if (root.Type() != Json::JsonType::ARRAY) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, UNEXPECTED_REPLY_MESSAGE);
    }
    const size_t itemCount = root.ItemCount();
    if (itemCount > MAX_CONTAINERS) {
        return Base::Status::Fail(Base::StatusCode::INTERNAL, UNEXPECTED_REPLY_MESSAGE);
    }
    for (size_t index = 0; index < itemCount; ++index) {
        Json::JsonValue item;
        if (!root.ItemAt(index, item) || item.Type() != Json::JsonType::OBJECT) {
            return Base::Status::Fail(Base::StatusCode::INTERNAL, UNEXPECTED_REPLY_MESSAGE);
        }
        ContainerInfo info;
        info.createdAt = 0;
        info.ports = nullptr;
        info.portCount = 0;

        // Id 取前 12 个字符
        const Base::TextView idText = ReadTextMember(item, FIELD_ID).Slice(0, MAX_ID_CHARS);
        if (!CopyText(arena, idText, info.id)) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
        // Names 取第一项并去掉开头的 '/'
        Base::TextView nameText = Base::TextView::FromCString("");
        Json::JsonValue names;
        if (item.FindMember(FIELD_NAMES, names) && names.Type() == Json::JsonType::ARRAY) {
            Json::JsonValue firstName;
            Base::TextView candidate;
            if (names.ItemAt(0, firstName) && firstName.GetText(candidate)) {
                nameText = candidate;
                if (nameText.length > 0 && nameText.data[0] == '/') {
                    nameText = nameText.Slice(1, nameText.length - 1);
                }
            }
        }
        if (!CopyText(arena, nameText, info.name)) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
        if (!CopyText(arena, ReadTextMember(item, FIELD_IMAGE), info.image)) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
        if (!CopyText(arena, ReadTextMember(item, FIELD_STATE), info.state)) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
        if (!CopyText(arena, ReadTextMember(item, FIELD_STATUS), info.status)) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
        int64_t createdAt = 0;
        if (ReadInt64Member(item, FIELD_CREATED, createdAt)) {
            info.createdAt = createdAt;
        }

        // 端口映射最多 64 个
        Json::JsonValue portsValue;
        if (item.FindMember(FIELD_PORTS, portsValue) && portsValue.Type() == Json::JsonType::ARRAY) {
            const size_t portTotal = portsValue.ItemCount();
            const size_t portLimit = portTotal > MAX_PORTS ? MAX_PORTS : portTotal;
            if (portLimit > 0) {
                Base::TextView* portItems = static_cast<Base::TextView*>(
                    arena.Allocate(portLimit * sizeof(Base::TextView), alignof(Base::TextView)));
                if (portItems == nullptr) {
                    return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
                }
                size_t portCount = 0;
                for (size_t portIndex = 0; portIndex < portLimit; ++portIndex) {
                    Json::JsonValue port;
                    if (!portsValue.ItemAt(portIndex, port) || port.Type() != Json::JsonType::OBJECT) {
                        continue;
                    }
                    Base::TextBuffer portBuffer(arena, PORT_BUFFER_BYTES);
                    bool portOutOfMemory = false;
                    if (!AppendPortText(portBuffer, port, portOutOfMemory)) {
                        if (portOutOfMemory) {
                            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
                        }
                        continue;
                    }
                    Base::TextView portTarget;
                    if (!CopyText(arena, portBuffer.View(), portTarget)) {
                        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
                    }
                    portItems[portCount] = portTarget;
                    ++portCount;
                }
                info.ports = portItems;
                info.portCount = portCount;
            }
        }
        const Base::Status pushStatus = containers.Push(info);
        if (!pushStatus.IsOk()) {
            return pushStatus;
        }
    }
    return Base::Status::Ok();
}

Base::Status ListContainers(Base::Arena& arena, const char* socketPath, bool includeStopped, int64_t deadlineMs, Base::Array<ContainerInfo>& containers)
{
    const char* const listPath = includeStopped ? LIST_PATH_ALL : LIST_PATH_STOPPED;
    DockerResponse response;
    const Base::Status requestStatus = RequestDocker(arena, socketPath, METHOD_GET, listPath, MAX_LIST_BODY_BYTES, deadlineMs, response);
    if (!requestStatus.IsOk()) {
        return requestStatus;
    }
    if (response.statusCode != HTTP_OK) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, DOCKER_ERROR_MESSAGE);
    }
    return ParseContainers(arena, response.body, containers);
}

Base::Status ReadContainerLogs(Base::Arena& arena, const char* socketPath, Base::TextView container, size_t lines, int64_t deadlineMs, Base::TextView& text, bool& isTruncated)
{
    if (!IsValidContainerName(container)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_CONTAINER_NAME_MESSAGE);
    }
    if (lines < 1 || lines > MAX_LOG_LINES) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_LOG_LINES_MESSAGE);
    }

    // 拼出日志路径：/containers/<名字>/logs?stdout=1&stderr=1&timestamps=1&tail=<lines>
    Base::TextBuffer pathBuffer(arena, PATH_BUFFER_BYTES);
    Base::Status pathStatus = pathBuffer.Append(Base::TextView::FromCString(CONTAINER_PATH_PREFIX));
    AppendPiece(pathBuffer, container, pathStatus);
    AppendPiece(pathBuffer, Base::TextView::FromCString(LOGS_PATH_SUFFIX), pathStatus);
    if (pathStatus.IsOk()) {
        pathStatus = pathBuffer.AppendUint64(static_cast<uint64_t>(lines));
    }
    const char* pathText = nullptr;
    if (pathStatus.IsOk()) {
        pathStatus = pathBuffer.ToCString(pathText);
    }
    if (!pathStatus.IsOk()) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_DOCKER_REQUEST_MESSAGE);
    }

    DockerResponse response;
    const Base::Status requestStatus = RequestDocker(arena, socketPath, METHOD_GET, pathText, MAX_LOG_BODY_BYTES, deadlineMs, response);
    if (!requestStatus.IsOk()) {
        return requestStatus;
    }
    if (response.statusCode == HTTP_NOT_FOUND) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, CONTAINER_NOT_FOUND_MESSAGE);
    }
    if (response.statusCode != HTTP_OK) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, DOCKER_ERROR_MESSAGE);
    }

    // 前 8 个字节符合帧头格式时逐帧解析，否则原样返回（容器有终端时没有帧头）
    const bool hasFrameHeader = response.body.length >= FRAME_HEADER_BYTES
        && static_cast<unsigned char>(response.body.data[0]) <= FRAME_STDERR
        && response.body.data[1] == 0
        && response.body.data[2] == 0
        && response.body.data[3] == 0;
    if (!hasFrameHeader) {
        text = response.body;
        isTruncated = response.isTruncated;
        return Base::Status::Ok();
    }
    Base::TextBuffer output(arena, MAX_LOG_BODY_BYTES);
    isTruncated = response.isTruncated;
    size_t offset = 0;
    while (offset < response.body.length) {
        if (response.body.length - offset < FRAME_HEADER_BYTES) {
            // 剩下的字节连帧头都不完整，结束
            break;
        }
        // 后 4 个字节是帧内容的大端长度
        uint64_t frameLength = 0;
        for (size_t index = 4; index < FRAME_HEADER_BYTES; ++index) {
            frameLength = frameLength * 256 + static_cast<uint64_t>(static_cast<unsigned char>(response.body.data[offset + index]));
        }
        offset += FRAME_HEADER_BYTES;
        const size_t available = response.body.length - offset;
        const uint64_t available64 = static_cast<uint64_t>(available);
        const bool isIncomplete = available64 < frameLength;
        const size_t contentBytes = isIncomplete ? available : static_cast<size_t>(frameLength);
        const Base::TextView payload = response.body.Slice(offset, contentBytes);
        bool logOutOfMemory = false;
        if (!AppendLogBytes(payload, output, isTruncated, logOutOfMemory)) {
            if (logOutOfMemory) {
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
            }
            break;
        }
        if (isIncomplete) {
            // 最后一帧不完整，复制已有的部分之后结束
            break;
        }
        offset += contentBytes;
    }
    text = output.View();
    return Base::Status::Ok();
}

Base::Status ControlContainer(Base::Arena& arena, const char* socketPath, Base::TextView container, ContainerAction action, int64_t deadlineMs, bool& changed)
{
    if (!IsValidContainerName(container)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_CONTAINER_NAME_MESSAGE);
    }
    const char* actionSuffix = ACTION_START_PATH;
    if (action == ContainerAction::STOP) {
        actionSuffix = ACTION_STOP_PATH;
    } else if (action == ContainerAction::RESTART) {
        actionSuffix = ACTION_RESTART_PATH;
    }
    Base::TextView actionPath;
    if (!BuildContainerPath(arena, container, actionSuffix, actionPath)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, INVALID_DOCKER_REQUEST_MESSAGE);
    }
    // 动作路径要能转成以 0 结尾的文本
    char* pathCopy = static_cast<char*>(arena.Allocate(actionPath.length + 1, 1));
    if (pathCopy == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
    }
    memcpy(pathCopy, actionPath.data, actionPath.length);
    pathCopy[actionPath.length] = '\0';

    DockerResponse response;
    const Base::Status requestStatus = RequestDocker(arena, socketPath, METHOD_POST, pathCopy, MAX_ACTION_BODY_BYTES, deadlineMs, response);
    if (!requestStatus.IsOk()) {
        return requestStatus;
    }
    if (response.statusCode == HTTP_NO_CONTENT) {
        changed = true;
        return Base::Status::Ok();
    }
    if (response.statusCode == HTTP_NOT_MODIFIED) {
        changed = false;
        return Base::Status::Ok();
    }
    if (response.statusCode == HTTP_NOT_FOUND) {
        return Base::Status::Fail(Base::StatusCode::NOT_FOUND, CONTAINER_NOT_FOUND_MESSAGE);
    }
    return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, DOCKER_ERROR_MESSAGE);
}

}
