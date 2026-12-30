// container_logs 工具：读取 Docker 容器日志，去掉 ANSI 转义序列并脱敏。
// SPDX-License-Identifier: GPL-3.0-only

#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/DockerClient.h"
#include "Policy/Redactor.h"
#include "System/Clock.h"
#include "Tools/ToolSupport.h"

#include <stddef.h>
#include <stdint.h>

namespace Tools::ContainerLogs {

Base::Status ReadLogs(ToolContext& context, const Json::JsonValue& arguments, const char* socketPath, Json::JsonWriter& result);

namespace {

// 内存池与日志上限
const size_t WORK_CHUNK_BYTES = 65536;
const size_t WORK_MAX_BYTES = 8388608;
const size_t MAX_CONTAINER_NAME_BYTES = 128;
const size_t MAX_LOG_TEXT_BYTES = 65536;

// 行数参数范围
const int64_t MIN_LINES = 1;
const int64_t MAX_LINES = 500;
const int64_t DEFAULT_LINES = 100;

// 超时上限（毫秒）
const int DOCKER_TIMEOUT_MS = 15000;

// 允许的参数名
const char* const ALLOWED_ARGUMENTS[] = {"container", "lines"};

// 去掉 ANSI 转义序列（ESC '[' 到 0x40..0x7E）以及除换行、制表符外的控制字符
Base::Status CleanLogText(Base::Arena& arena, Base::TextView rawText, Base::TextView& cleanedText)
{
    if (rawText.length == 0) {
        cleanedText = Base::TextView{"", 0};
        return Base::Status::Ok();
    }

    char* output = static_cast<char*>(arena.Allocate(rawText.length, 1));
    if (output == nullptr) {
        return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
    }

    size_t writeIndex = 0;
    size_t readIndex = 0;
    while (readIndex < rawText.length) {
        const unsigned char byte = static_cast<unsigned char>(rawText.data[readIndex]);
        if (byte == 0x1B && readIndex + 1 < rawText.length && rawText.data[readIndex + 1] == '[') {
            readIndex += 2;
            while (readIndex < rawText.length) {
                const unsigned char seqByte = static_cast<unsigned char>(rawText.data[readIndex]);
                ++readIndex;
                if (seqByte >= 0x40 && seqByte <= 0x7E) {
                    break;
                }
            }
            continue;
        }
        if ((byte < 0x20 || byte == 0x7F) && byte != '\n' && byte != '\t') {
            ++readIndex;
            continue;
        }
        output[writeIndex] = static_cast<char>(byte);
        ++writeIndex;
        ++readIndex;
    }

    cleanedText = Base::TextView{output, writeIndex};
    return Base::Status::Ok();
}

// 保留最后不超过 MAX_LOG_TEXT_BYTES 字节，并尽量从整行开始
Base::TextView TailWholeLines(Base::TextView text, bool& wasTruncated)
{
    if (text.length <= MAX_LOG_TEXT_BYTES) {
        wasTruncated = false;
        return text;
    }
    wasTruncated = true;
    size_t start = text.length - MAX_LOG_TEXT_BYTES;
    for (size_t index = start; index < text.length; ++index) {
        if (text.data[index] == '\n') {
            if (index + 1 < text.length) {
                start = index + 1;
            }
            break;
        }
    }
    return text.Slice(start, text.length - start);
}

// 判断工具是否可用
bool IsAvailable()
{
    return Platform::IsDockerAvailable(Platform::DOCKER_SOCKET_PATH);
}

// 工具入口：使用默认 Docker 套接字
Base::Status Handle(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    return ReadLogs(context, arguments, Platform::DOCKER_SOCKET_PATH, result);
}

}

Base::Status ReadLogs(ToolContext& context, const Json::JsonValue& arguments, const char* socketPath, Json::JsonWriter& result)
{
    Tools::ToolArguments args(context.arena, arguments);
    Base::Status status = args.AllowOnly(ALLOWED_ARGUMENTS, sizeof(ALLOWED_ARGUMENTS) / sizeof(ALLOWED_ARGUMENTS[0]));
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView container = Base::TextView::FromCString("");
    status = args.ReadText("container", MAX_CONTAINER_NAME_BYTES, container);
    if (!status.IsOk()) {
        return status;
    }
    if (container.length == 0) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "container: required");
    }
    if (!Platform::IsValidContainerName(container)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "container: invalid container name");
    }

    int64_t lines = DEFAULT_LINES;
    status = args.ReadInt64("lines", MIN_LINES, MAX_LINES, lines);
    if (!status.IsOk()) {
        return status;
    }

    const int timeoutMs = Tools::RemainingTimeoutMs(context.deadlineMs, DOCKER_TIMEOUT_MS);
    if (timeoutMs == 0) {
        return Base::Status::Fail(Base::StatusCode::TIMED_OUT, "deadline reached");
    }

    Base::Arena workArena(WORK_CHUNK_BYTES, WORK_MAX_BYTES);
    Base::TextView rawText = Base::TextView::FromCString("");
    bool dockerTruncated = false;
    const int64_t callDeadlineMs = System::MonotonicMs() + static_cast<int64_t>(timeoutMs);
    status = Platform::ReadContainerLogs(workArena, socketPath, container, static_cast<size_t>(lines), callDeadlineMs, rawText, dockerTruncated);
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView cleanedText = Base::TextView::FromCString("");
    status = CleanLogText(workArena, rawText, cleanedText);
    if (!status.IsOk()) {
        return status;
    }

    Base::TextView redactedText = Base::TextView::FromCString("");
    if (!Policy::RedactText(workArena, cleanedText, redactedText).IsOk()) {
        redactedText = Base::TextView::FromCString("***");
    }

    bool tailTruncated = false;
    const Base::TextView finalText = TailWholeLines(redactedText, tailTruncated);
    const bool truncated = dockerTruncated || tailTruncated;

    result.BeginObject();
    result.Key("container");
    result.Text(container);
    result.Key("text");
    result.Text(finalText);
    result.Key("truncated");
    result.Bool(truncated);
    Tools::WriteDataNotice(result);
    result.EndObject();

    return Base::Status::Ok();
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "container_logs",
    "Read container logs",
    "Read recent stdout and stderr logs from a Docker container.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"container\"],\"properties\":{\"container\":{\"type\":\"string\",\"description\":\"Container name or ID\"},\"lines\":{\"type\":\"integer\",\"description\":\"Number of trailing log lines to read\",\"minimum\":1,\"maximum\":500,\"default\":100}}}",
    RiskLevel::READ_ONLY,
    IsAvailable,
    Handle
};

}
