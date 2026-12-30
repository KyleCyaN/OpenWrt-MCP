// 模拟 ssh 程序：用于电脑端整体测试，按目标用户名模拟各种正常与异常路由器行为。
// SPDX-License-Identifier: GPL-3.0-only
#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonWriter.h"
#include "Platform/Host.h"
#include "Platform/LineReader.h"
#include "Platform/Stream.h"
#include "Platform/Thread.h"
#include "Server/SshArguments.h"
#include "Text/JsonTree.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

const size_t ARENA_CHUNK_BYTES = 64 * 1024;
const size_t ARENA_MAX_BYTES = 16 * 1024 * 1024;
const size_t MAX_INPUT_LINE_BYTES = 1024 * 1024;
const size_t HUGE_LINE_BYTES = 5 * 1024 * 1024;
const uint32_t SLOW_DELAY_MS = 1500;

// 向指定流写入一行文本
void WriteLine(Platform::Stream stream, Base::TextView line)
{
    if (line.length > 0 && line.data != nullptr) {
        (void)Platform::WriteStream(stream, line.data, line.length);
    }
    (void)Platform::WriteStream(stream, "\n", 1);
}

// 写入标准输出一行
void WriteStdoutLine(Base::TextView line)
{
    WriteLine(Platform::StandardOutput(), line);
}

// 写入标准错误一行
void WriteStderrLine(Base::TextView line)
{
    WriteLine(Platform::StandardError(), line);
}

// 在状态目录下追加一行到指定文件
void AppendStateLine(const char* fileName, Base::TextView line)
{
    const char* stateDir = getenv("FAKE_SSH_STATE");
    if (stateDir == nullptr || stateDir[0] == '\0') {
        return;
    }
    char filePath[1024];
    int written = snprintf(filePath, sizeof(filePath), "%s/%s", stateDir, fileName);
    if (written <= 0 || static_cast<size_t>(written) >= sizeof(filePath)) {
        return;
    }
    FILE* file = fopen(filePath, "ab");
    if (file == nullptr) {
        return;
    }
    if (line.length > 0 && line.data != nullptr) {
        (void)fwrite(line.data, 1, line.length, file);
    }
    (void)fwrite("\n", 1, 1, file);
    (void)fclose(file);
}

// 检查状态目录下的文件是否存在
bool StateFileExists(const char* fileName)
{
    const char* stateDir = getenv("FAKE_SSH_STATE");
    if (stateDir == nullptr || stateDir[0] == '\0') {
        return false;
    }
    char filePath[1024];
    int written = snprintf(filePath, sizeof(filePath), "%s/%s", stateDir, fileName);
    if (written <= 0 || static_cast<size_t>(written) >= sizeof(filePath)) {
        return false;
    }
    FILE* file = fopen(filePath, "rb");
    if (file == nullptr) {
        return false;
    }
    (void)fclose(file);
    return true;
}

// 检查并创建 once 标记文件，返回是否已经存在
bool CheckAndMarkOnce()
{
    if (StateFileExists("once.seen")) {
        return true;
    }
    AppendStateLine("once.seen", Base::TextView::FromCString("1"));
    return false;
}

// 查找字符在 TextView 中首次出现的位置，找不到返回 text.length
size_t FindChar(Base::TextView text, char ch)
{
    for (size_t index = 0; index < text.length; ++index) {
        if (text.data[index] == ch) {
            return index;
        }
    }
    return text.length;
}

// 从参数中提取端口与目标（user@host）
bool ExtractPortAndTarget(const Base::Array<Base::TextView>& arguments, uint16_t& port, Base::TextView& target)
{
    port = 22;
    target = Base::TextView{nullptr, 0};
    for (size_t index = 0; index < arguments.Count(); ++index) {
        Base::TextView arg = arguments.At(index);
        if (arg.Equals(Base::TextView::FromCString("-p")) && index + 1 < arguments.Count()) {
            uint64_t parsed = 0;
            if (!arguments.At(index + 1).ParseUint64(parsed) || parsed == 0 || parsed > 65535) {
                return false;
            }
            port = static_cast<uint16_t>(parsed);
            index += 1;
            continue;
        }
        if (FindChar(arg, '@') < arg.length) {
            target = arg;
            break;
        }
    }
    return target.length > 0;
}

// 校验命令行参数与 Server::BuildSshArguments 生成的完全一致（除程序路径外）
bool VerifyArguments(const Base::Array<Base::TextView>& actual, Base::TextView target, uint16_t port)
{
    Base::Arena arena(4096, 65536);
    Base::Array<Base::TextView> expected(arena);
    if (!Server::BuildSshArguments(arena, Base::TextView::FromCString("ssh"), target, port, expected).IsOk()) {
        return false;
    }
    if (actual.Count() + 1 != expected.Count()) {
        return false;
    }
    for (size_t index = 0; index < actual.Count(); ++index) {
        if (!actual.At(index).Equals(expected.At(index + 1))) {
            return false;
        }
    }
    return true;
}

// 输出连接失败错误并退出 255
int ExitConnectError(Base::TextView hostIp, uint16_t port, const char* reason)
{
    Base::Arena arena(1024, 4096);
    Base::TextBuffer msg(arena, 1024);
    (void)msg.Append(Base::TextView::FromCString("ssh: connect to host "));
    (void)msg.Append(hostIp);
    (void)msg.Append(Base::TextView::FromCString(" port "));
    (void)msg.AppendUint64(port);
    (void)msg.Append(Base::TextView::FromCString(": "));
    (void)msg.Append(Base::TextView::FromCString(reason));
    WriteStderrLine(msg.View());
    return 255;
}

// 发送 JSON-RPC 错误应答
void SendError(Base::TextView idRaw, int64_t code, const char* message)
{
    Base::Arena arena(4096, 65536);
    Base::TextBuffer buf(arena, 65536);
    Json::JsonWriter writer(buf);
    (void)writer.BeginObject();
    (void)writer.Key("jsonrpc");
    (void)writer.Text(Base::TextView::FromCString("2.0"));
    (void)writer.Key("id");
    if (idRaw.length > 0) {
        (void)writer.Raw(idRaw);
    } else {
        (void)writer.Null();
    }
    (void)writer.Key("error");
    (void)writer.BeginObject();
    (void)writer.Key("code");
    (void)writer.Int64(code);
    (void)writer.Key("message");
    (void)writer.Text(Base::TextView::FromCString(message));
    (void)writer.EndObject();
    (void)writer.EndObject();
    if (writer.Finish().IsOk()) {
        WriteStdoutLine(buf.View());
    }
}

// 写入单个工具定义
void WriteTool(Json::JsonWriter& writer, const char* name)
{
    (void)writer.BeginObject();
    (void)writer.Key("name");
    (void)writer.Text(Base::TextView::FromCString(name));
    (void)writer.Key("description");
    (void)writer.Text(Base::TextView::FromCString(name));
    (void)writer.Key("inputSchema");
    (void)writer.BeginObject();
    (void)writer.Key("type");
    (void)writer.Text(Base::TextView::FromCString("object"));
    (void)writer.EndObject();
    (void)writer.EndObject();
}

// 处理 server/discover
void HandleDiscover(Base::TextView idRaw)
{
    Base::Arena arena(4096, 65536);
    Base::TextBuffer buf(arena, 65536);
    Json::JsonWriter writer(buf);
    (void)writer.BeginObject();
    (void)writer.Key("jsonrpc");
    (void)writer.Text(Base::TextView::FromCString("2.0"));
    (void)writer.Key("id");
    (void)writer.Raw(idRaw);
    (void)writer.Key("result");
    (void)writer.BeginObject();
    (void)writer.Key("resultType");
    (void)writer.Text(Base::TextView::FromCString("complete"));
    (void)writer.Key("_meta");
    (void)writer.BeginObject();
    (void)writer.Key("io.modelcontextprotocol/serverInfo");
    (void)writer.BeginObject();
    (void)writer.Key("name");
    (void)writer.Text(Base::TextView::FromCString("openwrt-mcp"));
    (void)writer.Key("version");
    (void)writer.Text(Base::TextView::FromCString("0.1.0"));
    (void)writer.EndObject();
    (void)writer.EndObject();
    (void)writer.Key("supportedVersions");
    (void)writer.BeginArray();
    (void)writer.Text(Base::TextView::FromCString("2026-07-28"));
    (void)writer.EndArray();
    (void)writer.EndObject();
    (void)writer.EndObject();
    if (writer.Finish().IsOk()) {
        WriteStdoutLine(buf.View());
    }
}

// 处理 tools/list
void HandleToolsList(Base::TextView idRaw, Base::TextView userName)
{
    Base::Arena arena(16384, 262144);
    Base::TextBuffer buf(arena, 262144);
    Json::JsonWriter writer(buf);
    (void)writer.BeginObject();
    (void)writer.Key("jsonrpc");
    (void)writer.Text(Base::TextView::FromCString("2.0"));
    (void)writer.Key("id");
    (void)writer.Raw(idRaw);
    (void)writer.Key("result");
    (void)writer.BeginObject();
    (void)writer.Key("resultType");
    (void)writer.Text(Base::TextView::FromCString("complete"));
    (void)writer.Key("ttlMs");
    (void)writer.Int64(60000);
    (void)writer.Key("tools");
    (void)writer.BeginArray();
    WriteTool(writer, "system_info");
    if (!userName.Equals(Base::TextView::FromCString("partial"))) {
        WriteTool(writer, "network_status");
    }
    WriteTool(writer, "log_read");
    WriteTool(writer, "process_list");
    WriteTool(writer, "service_list");
    if (!userName.Equals(Base::TextView::FromCString("guarded")) || StateFileExists("allowed")) {
        WriteTool(writer, "system_reboot");
    }
    WriteTool(writer, "file_read");
    (void)writer.EndArray();
    (void)writer.EndObject();
    (void)writer.EndObject();
    if (writer.Finish().IsOk()) {
        WriteStdoutLine(buf.View());
    }
}

// 发送回显结果
void SendEchoResult(
    Base::TextView idRaw,
    Base::TextView target,
    uint16_t port,
    Base::TextView toolName,
    Base::TextView argumentsRaw,
    Base::TextView clientName)
{
    Base::Arena arena(8192, 262144);
    Base::TextBuffer structuredBuf(arena, 131072);
    Json::JsonWriter structuredWriter(structuredBuf);
    (void)structuredWriter.BeginObject();
    (void)structuredWriter.Key("target");
    (void)structuredWriter.Text(target);
    (void)structuredWriter.Key("port");
    (void)structuredWriter.Uint64(port);
    (void)structuredWriter.Key("tool");
    (void)structuredWriter.Text(toolName);
    (void)structuredWriter.Key("arguments");
    if (argumentsRaw.length > 0) {
        (void)structuredWriter.Raw(argumentsRaw);
    } else {
        (void)structuredWriter.BeginObject();
        (void)structuredWriter.EndObject();
    }
    (void)structuredWriter.Key("client");
    (void)structuredWriter.Text(clientName);
    (void)structuredWriter.EndObject();
    if (!structuredWriter.Finish().IsOk()) {
        return;
    }

    Base::TextBuffer respBuf(arena, 262144);
    Json::JsonWriter respWriter(respBuf);
    (void)respWriter.BeginObject();
    (void)respWriter.Key("jsonrpc");
    (void)respWriter.Text(Base::TextView::FromCString("2.0"));
    (void)respWriter.Key("id");
    (void)respWriter.Raw(idRaw);
    (void)respWriter.Key("result");
    (void)respWriter.BeginObject();
    (void)respWriter.Key("content");
    (void)respWriter.BeginArray();
    (void)respWriter.BeginObject();
    (void)respWriter.Key("type");
    (void)respWriter.Text(Base::TextView::FromCString("text"));
    (void)respWriter.Key("text");
    (void)respWriter.Text(structuredBuf.View());
    (void)respWriter.EndObject();
    (void)respWriter.EndArray();
    (void)respWriter.Key("structuredContent");
    (void)respWriter.Raw(structuredBuf.View());
    (void)respWriter.EndObject();
    (void)respWriter.EndObject();
    if (respWriter.Finish().IsOk()) {
        WriteStdoutLine(respBuf.View());
    }
}

// 发送工具拒绝结果
void SendRefuseResult(Base::TextView idRaw)
{
    Base::Arena arena(4096, 65536);
    Base::TextBuffer buf(arena, 65536);
    Json::JsonWriter writer(buf);
    (void)writer.BeginObject();
    (void)writer.Key("jsonrpc");
    (void)writer.Text(Base::TextView::FromCString("2.0"));
    (void)writer.Key("id");
    (void)writer.Raw(idRaw);
    (void)writer.Key("result");
    (void)writer.BeginObject();
    (void)writer.Key("isError");
    (void)writer.Bool(true);
    (void)writer.Key("content");
    (void)writer.BeginArray();
    (void)writer.BeginObject();
    (void)writer.Key("type");
    (void)writer.Text(Base::TextView::FromCString("text"));
    (void)writer.Key("text");
    (void)writer.Text(Base::TextView::FromCString("tool refused"));
    (void)writer.EndObject();
    (void)writer.EndArray();
    (void)writer.EndObject();
    (void)writer.EndObject();
    if (writer.Finish().IsOk()) {
        WriteStdoutLine(buf.View());
    }
}

// 发送超长单行
void SendHugeLine()
{
    char* block = static_cast<char*>(malloc(HUGE_LINE_BYTES));
    if (block == nullptr) {
        return;
    }
    memset(block, 'a', HUGE_LINE_BYTES);
    WriteStdoutLine(Base::TextView{block, HUGE_LINE_BYTES});
    free(block);
}

}

int main(int argumentCount, char** argumentValues)
{
    Base::Arena argArena(4096, 65536);
    Base::Array<Base::TextView> arguments(argArena);
    if (!Platform::ReadArguments(argArena, argumentCount, argumentValues, arguments).IsOk()) {
        WriteStderrLine(Base::TextView::FromCString("unexpected arguments"));
        return 99;
    }

    uint16_t port = 22;
    Base::TextView target{nullptr, 0};
    if (!ExtractPortAndTarget(arguments, port, target) || !VerifyArguments(arguments, target, port)) {
        WriteStderrLine(Base::TextView::FromCString("unexpected arguments"));
        return 99;
    }

    size_t atPos = FindChar(target, '@');
    Base::TextView userName = target.Slice(0, atPos);
    Base::TextView hostIp = target.Slice(atPos + 1, target.length - atPos - 1);

    AppendStateLine("started.txt", target);

    if (userName.Equals(Base::TextView::FromCString("dead"))) {
        return ExitConnectError(hostIp, port, "Connection timed out");
    }
    if (userName.Equals(Base::TextView::FromCString("once")) && !CheckAndMarkOnce()) {
        return ExitConnectError(hostIp, port, "Connection timed out");
    }
    if (userName.Equals(Base::TextView::FromCString("refused"))) {
        return ExitConnectError(hostIp, port, "Connection refused");
    }
    if (userName.Equals(Base::TextView::FromCString("denied"))) {
        Base::Arena errArena(1024, 4096);
        Base::TextBuffer errBuf(errArena, 1024);
        (void)errBuf.Append(target);
        (void)errBuf.Append(Base::TextView::FromCString(": Permission denied (publickey)."));
        WriteStderrLine(errBuf.View());
        return 255;
    }
    if (userName.Equals(Base::TextView::FromCString("changed"))) {
        WriteStderrLine(Base::TextView::FromCString("@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@"));
        WriteStderrLine(Base::TextView::FromCString("@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @"));
        WriteStderrLine(Base::TextView::FromCString("@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@"));
        WriteStderrLine(Base::TextView::FromCString("IT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!"));
        WriteStderrLine(Base::TextView::FromCString("Host key verification failed."));
        return 255;
    }
    if (userName.Equals(Base::TextView::FromCString("missing"))) {
        WriteStderrLine(Base::TextView::FromCString("ash: openwrt-mcp: not found"));
        return 127;
    }

    Platform::LineReader reader(Platform::StandardInput(), MAX_INPUT_LINE_BYTES);
    Base::Arena lineArena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    Base::TextView line{nullptr, 0};
    while (reader.ReadLine(line) == Platform::ReadResult::LINE) {
        if (userName.Equals(Base::TextView::FromCString("mute"))) {
            continue;
        }
        lineArena.Reset();
        const Text::JsonNode* root = nullptr;
        if (!Text::ParseJson(lineArena, line, root).IsOk() || root == nullptr || root->type != Text::NodeType::OBJECT) {
            continue;
        }
        const Text::JsonNode* idNode = root->Find("id");
        if (idNode == nullptr || idNode->raw.length == 0) {
            continue;
        }
        const Text::JsonNode* methodNode = root->Find("method");
        if (methodNode == nullptr || methodNode->type != Text::NodeType::TEXT) {
            continue;
        }

        if (methodNode->text.Equals(Base::TextView::FromCString("server/discover"))) {
            if (userName.Equals(Base::TextView::FromCString("old"))) {
                SendError(idNode->raw, -32601, "Method not found");
            } else {
                HandleDiscover(idNode->raw);
            }
            continue;
        }

        if (methodNode->text.Equals(Base::TextView::FromCString("tools/list"))) {
            HandleToolsList(idNode->raw, userName);
            continue;
        }

        if (methodNode->text.Equals(Base::TextView::FromCString("tools/call"))) {
            const Text::JsonNode* paramsNode = root->Find("params");
            const Text::JsonNode* nameNode = (paramsNode != nullptr) ? paramsNode->Find("name") : nullptr;
            Base::TextView toolName = (nameNode != nullptr && nameNode->type == Text::NodeType::TEXT)
                ? nameNode->text
                : Base::TextView{nullptr, 0};

            const Text::JsonNode* argsNode = (paramsNode != nullptr) ? paramsNode->Find("arguments") : nullptr;
            Base::TextView argsRaw = (argsNode != nullptr) ? argsNode->raw : Base::TextView{nullptr, 0};

            Base::TextView clientName = Base::TextView::FromCString("");
            const Text::JsonNode* metaNode = (paramsNode != nullptr) ? paramsNode->Find("_meta") : nullptr;
            const Text::JsonNode* clientInfoNode =
                (metaNode != nullptr) ? metaNode->Find("io.modelcontextprotocol/clientInfo") : nullptr;
            const Text::JsonNode* clientNode =
                (clientInfoNode != nullptr) ? clientInfoNode->Find("name") : nullptr;
            if (clientNode != nullptr && clientNode->type == Text::NodeType::TEXT) {
                clientName = clientNode->text;
            }

            Base::TextView behavior = Base::TextView::FromCString("echo");
            const Text::JsonNode* behaviorNode = (argsNode != nullptr) ? argsNode->Find("behavior") : nullptr;
            if (behaviorNode != nullptr && behaviorNode->type == Text::NodeType::TEXT) {
                behavior = behaviorNode->text;
            }

            if (behavior.Equals(Base::TextView::FromCString("silent"))) {
                continue;
            }
            if (behavior.Equals(Base::TextView::FromCString("drop"))) {
                return 1;
            }
            if (behavior.Equals(Base::TextView::FromCString("garbage"))) {
                WriteStdoutLine(Base::TextView::FromCString("not json"));
                continue;
            }
            if (behavior.Equals(Base::TextView::FromCString("huge"))) {
                SendHugeLine();
                continue;
            }
            if (behavior.Equals(Base::TextView::FromCString("refuse"))) {
                SendRefuseResult(idNode->raw);
                continue;
            }
            if (behavior.Equals(Base::TextView::FromCString("rpc_error"))) {
                SendError(idNode->raw, -32000, "router rpc error");
                continue;
            }
            if (behavior.Equals(Base::TextView::FromCString("slow"))) {
                Platform::Event sleeper(true);
                (void)sleeper.Wait(SLOW_DELAY_MS);
            }
            SendEchoResult(idNode->raw, target, port, toolName, argsRaw, clientName);
            continue;
        }

        SendError(idNode->raw, -32601, "Method not found");
    }

    AppendStateLine("ended.txt", target);
    return 0;
}
