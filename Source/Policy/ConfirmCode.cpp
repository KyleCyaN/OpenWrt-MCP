// 一次性确认码实现：每个确认码一个状态文件，文件名取自确认码的摘要，内容记录绑定的摘要和到期时刻。
// SPDX-License-Identifier: GPL-3.0-only

#include "Policy/ConfirmCode.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Random.h"
#include "Base/Sha256.h"
#include "Base/TextBuffer.h"
#include "System/StateFile.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

namespace Policy {

namespace {
// 确认码的字符表，共 32 个
const char CODE_ALPHABET[] = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const size_t CODE_ALPHABET_SIZE = 32;

// 随机字节只取低 5 位选一个字符
const uint32_t CODE_INDEX_MASK = 0x1f;

// 状态文件名以这个前缀开头，后面跟确认码摘要的前 32 个十六进制字符
const char* const CONFIRM_FILE_PREFIX = "confirm-";
const size_t FILE_NAME_HEX_LENGTH = 32;
const size_t FILE_NAME_BYTES = 64;

// 绑定内容摘要的十六进制长度
const size_t BOUND_DIGEST_HEX_LENGTH = Base::SHA256_BYTES * 2;

// 状态文件内容的最大字节数：摘要、空格与到期时刻的十进制文本都装得下
const size_t MAX_STATE_CONTENT_BYTES = 256;

// 最多同时保留的确认码个数
const size_t MAX_CONFIRM_CODES = 32;

// 十进制长整数文本的缓冲大小
const size_t NUMBER_TEXT_BYTES = 32;

// 读一个状态文件和列出目录用的内存池参数
const size_t SCAN_ARENA_CHUNK_BYTES = 4096;
const size_t SCAN_ARENA_MAX_BYTES = 65536;

// 十六进制数字
const char HEX_DIGITS[] = "0123456789abcdef";

// 失败说明
const char* const INVALID_CODE_MESSAGE = "invalid or expired confirm code";
const char* const CHANGED_MESSAGE = "the arguments or the device state changed; request a new confirm code";

// 十六进制字符转数字，不是十六进制时返回 -1
int HexDigitValue(char value)
{
    if (value >= '0' && value <= '9') {
        return value - '0';
    }
    if (value >= 'a' && value <= 'f') {
        return value - 'a' + 10;
    }
    if (value >= 'A' && value <= 'F') {
        return value - 'A' + 10;
    }
    return -1;
}

// ASCII 小写字母转成大写，其余字节不变
char ToUpperAscii(char value)
{
    if (value >= 'a' && value <= 'z') {
        return static_cast<char>(value - 'a' + 'A');
    }
    return value;
}

// 把字节数组写成小写十六进制文本，text 至少 2 倍 length 加 1 字节
void EncodeHex(const uint8_t* bytes, size_t length, char* text)
{
    for (size_t index = 0; index < length; ++index) {
        text[index * 2] = HEX_DIGITS[bytes[index] >> 4];
        text[index * 2 + 1] = HEX_DIGITS[bytes[index] & 0x0f];
    }
    text[length * 2] = '\0';
}

// 把 64 位十六进制文本解析成 32 字节摘要，格式不对返回 false
bool ParseHexDigest(const char* text, size_t textLength, uint8_t (&digest)[Base::SHA256_BYTES])
{
    if (textLength != BOUND_DIGEST_HEX_LENGTH) {
        return false;
    }
    for (size_t index = 0; index < Base::SHA256_BYTES; ++index) {
        int high = HexDigitValue(text[index * 2]);
        int low = HexDigitValue(text[index * 2 + 1]);
        if (high < 0 || low < 0) {
            return false;
        }
        digest[index] = static_cast<uint8_t>((high << 4) | low);
    }
    return true;
}

// 计算 工具名 + '\n' + 绑定文本长度的十进制文本 + '\n' + 绑定文本 的摘要
void ComputeBoundDigest(const char* toolName, Base::TextView boundText, uint8_t (&digest)[Base::SHA256_BYTES])
{
    Base::Sha256 hasher;
    const char* nameText = toolName == nullptr ? "" : toolName;
    hasher.Update(nameText, strlen(nameText));
    const char newline = '\n';
    hasher.Update(&newline, 1);
    char lengthText[NUMBER_TEXT_BYTES];
    const int written = snprintf(lengthText, sizeof(lengthText), "%llu", static_cast<unsigned long long>(boundText.length));
    if (written > 0 && static_cast<size_t>(written) < sizeof(lengthText)) {
        hasher.Update(lengthText, static_cast<size_t>(written));
    }
    hasher.Update(&newline, 1);
    hasher.Update(boundText.data, boundText.length);
    hasher.Finish(digest);
}

// 计算确认码的状态文件名：confirm- 加确认码摘要的前 32 个十六进制字符
void ComputeFileName(const char* code, char (&fileName)[FILE_NAME_BYTES])
{
    uint8_t digest[Base::SHA256_BYTES];
    Base::Sha256 hasher;
    hasher.Update(code, CONFIRM_CODE_LENGTH);
    hasher.Finish(digest);
    size_t prefixLength = strlen(CONFIRM_FILE_PREFIX);
    memcpy(fileName, CONFIRM_FILE_PREFIX, prefixLength);
    // 只编码摘要的前 16 字节，得到 32 个十六进制字符，结尾的 0 由 EncodeHex 写入
    EncodeHex(digest, FILE_NAME_HEX_LENGTH / 2, fileName + prefixLength);
}

// 生成一个以 0 结尾的确认码，随机源不可用时返回失败
Base::Status GenerateCode(char (&code)[CONFIRM_CODE_LENGTH + 1])
{
    uint8_t randomBytes[CONFIRM_CODE_LENGTH];
    Base::Status status = Base::FillRandom(randomBytes, sizeof(randomBytes));
    if (!status.IsOk()) {
        code[0] = '\0';
        return status;
    }
    for (size_t index = 0; index < CONFIRM_CODE_LENGTH; ++index) {
        size_t alphabetIndex = static_cast<size_t>(randomBytes[index] & CODE_INDEX_MASK) % CODE_ALPHABET_SIZE;
        code[index] = CODE_ALPHABET[alphabetIndex];
    }
    code[CONFIRM_CODE_LENGTH] = '\0';
    return Base::Status::Ok();
}

// 确认码是否只由字符表里的字符组成
bool IsCodeCharacter(char value)
{
    for (size_t index = 0; index < CODE_ALPHABET_SIZE; ++index) {
        if (CODE_ALPHABET[index] == value) {
            return true;
        }
    }
    return false;
}

// 状态文件里保存的一项：绑定的摘要与到期时刻
struct ConfirmRecord {
    // 绑定的摘要
    uint8_t boundDigest[Base::SHA256_BYTES];
    // 到期的单调毫秒时刻
    int64_t expiresAtMs;
};

// 解析状态文件内容，格式不对返回 false
bool ParseStateContent(Base::TextView content, ConfirmRecord& record)
{
    if (content.data == nullptr || content.length == 0 || content.length > MAX_STATE_CONTENT_BYTES) {
        return false;
    }
    // 内容必须是 "<摘要的 64 个十六进制字符> <到期的毫秒时刻>"，中间恰好一个空格
    if (content.length <= BOUND_DIGEST_HEX_LENGTH + 1 || content.data[BOUND_DIGEST_HEX_LENGTH] != ' ') {
        return false;
    }
    if (!ParseHexDigest(content.data, BOUND_DIGEST_HEX_LENGTH, record.boundDigest)) {
        return false;
    }
    Base::TextView expiryText = content.Slice(BOUND_DIGEST_HEX_LENGTH + 1, content.length - BOUND_DIGEST_HEX_LENGTH - 1);
    int64_t expiryMs = 0;
    if (!expiryText.ParseInt64(expiryMs)) {
        return false;
    }
    record.expiresAtMs = expiryMs;
    return true;
}

// 把确认记录写成状态文件内容，失败返回 false
bool FormatStateContent(const ConfirmRecord& record, char (&content)[MAX_STATE_CONTENT_BYTES], size_t& contentLength)
{
    char digestText[BOUND_DIGEST_HEX_LENGTH + 1];
    EncodeHex(record.boundDigest, sizeof(record.boundDigest), digestText);
    const int written = snprintf(content, MAX_STATE_CONTENT_BYTES, "%s %lld", digestText, static_cast<long long>(record.expiresAtMs));
    if (written < 0 || static_cast<size_t>(written) >= MAX_STATE_CONTENT_BYTES) {
        return false;
    }
    contentLength = static_cast<size_t>(written);
    return true;
}

// 收集当前有效的确认码文件，读不出或格式不对的直接删掉
void CollectLiveStateFiles(const char* directory, int64_t nowMs, Base::Arena& arena,
    Base::Array<const char*>& names, Base::Array<int64_t>& expiryTimes)
{
    Base::Array<const char*> found(arena);
    Base::Status listStatus = System::ListStateFiles(arena, directory, CONFIRM_FILE_PREFIX, found);
    if (!listStatus.IsOk()) {
        // 状态目录还不存在时没有确认码文件
        return;
    }
    size_t fileCount = found.Count();
    for (size_t index = 0; index < fileCount; ++index) {
        const char* name = found.At(index);
        Base::TextBuffer content(arena, MAX_STATE_CONTENT_BYTES);
        Base::Status readStatus = System::ReadStateFile(directory, name, content);
        ConfirmRecord record;
        if (!readStatus.IsOk() || !ParseStateContent(content.View(), record)) {
            // 读不出或格式不对的确认码文件直接删掉
            (void)System::RemoveStateFile(directory, name);
            continue;
        }
        if (nowMs > record.expiresAtMs) {
            // 已经过期的确认码文件直接删掉
            (void)System::RemoveStateFile(directory, name);
            continue;
        }
        // 内存不足时放弃剩下的文件，不影响已经收集到的结果
        Base::Status pushStatus = names.Push(name);
        if (!pushStatus.IsOk()) {
            return;
        }
        pushStatus = expiryTimes.Push(record.expiresAtMs);
        if (!pushStatus.IsOk()) {
            return;
        }
    }
}

// 删除到期最早的确认码文件，直到剩下的不超过 limit 个
void PruneStateFiles(const char* directory, int64_t nowMs, size_t limit)
{
    Base::Arena arena(SCAN_ARENA_CHUNK_BYTES, SCAN_ARENA_MAX_BYTES);
    Base::Array<const char*> names(arena);
    Base::Array<int64_t> expiryTimes(arena);
    CollectLiveStateFiles(directory, nowMs, arena, names, expiryTimes);
    size_t keptCount = names.Count();
    if (expiryTimes.Count() != keptCount) {
        // 两个数组必须一样长，不一致时不做清理
        return;
    }
    while (keptCount > limit) {
        // 找出到期最早的一项；到期时刻相同时取靠前的一项
        size_t oldestIndex = 0;
        for (size_t index = 1; index < keptCount; ++index) {
            if (expiryTimes.At(index) < expiryTimes.At(oldestIndex)) {
                oldestIndex = index;
            }
        }
        (void)System::RemoveStateFile(directory, names.At(oldestIndex));
        // 把末尾的一项搬到被删掉的位置，保持剩下内容的顺序无关紧要
        names.At(oldestIndex) = names.At(keptCount - 1);
        expiryTimes.At(oldestIndex) = expiryTimes.At(keptCount - 1);
        --keptCount;
    }
}
}

ConfirmCodeStore::ConfirmCodeStore(const char* stateDirectory)
{
    directory = stateDirectory;
}

Base::Status ConfirmCodeStore::Issue(const char* toolName, Base::TextView boundText, int64_t nowMs,
    char (&code)[CONFIRM_CODE_LENGTH + 1])
{
    if (directory == nullptr) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "state directory is missing");
    }
    if (nowMs > INT64_MAX - CONFIRM_LIFETIME_MS) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "monotonic time out of range");
    }
    // 先清理已过期的和格式不对的确认码文件，再为本次确认码腾出位置
    PruneStateFiles(directory, nowMs, MAX_CONFIRM_CODES - 1);

    Base::Status randomStatus = GenerateCode(code);
    if (!randomStatus.IsOk()) {
        return randomStatus;
    }

    ConfirmRecord record;
    ComputeBoundDigest(toolName, boundText, record.boundDigest);
    record.expiresAtMs = nowMs + CONFIRM_LIFETIME_MS;

    char content[MAX_STATE_CONTENT_BYTES];
    size_t contentLength = 0;
    if (!FormatStateContent(record, content, contentLength)) {
        code[0] = '\0';
        return Base::Status::Fail(Base::StatusCode::INTERNAL, "cannot format the confirm code");
    }
    char fileName[FILE_NAME_BYTES];
    ComputeFileName(code, fileName);
    Base::TextView contentView;
    contentView.data = content;
    contentView.length = contentLength;
    Base::Status createStatus = System::CreateStateFile(directory, fileName, contentView);
    if (!createStatus.IsOk()) {
        // 建立状态文件失败时不把确认码交出去
        memset(code, 0, CONFIRM_CODE_LENGTH + 1);
        return createStatus;
    }
    return createStatus;
}

Base::Status ConfirmCodeStore::Consume(const char* toolName, Base::TextView boundText, Base::TextView code,
    int64_t nowMs)
{
    if (directory == nullptr) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, INVALID_CODE_MESSAGE);
    }
    if (code.data == nullptr || code.length != CONFIRM_CODE_LENGTH) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, INVALID_CODE_MESSAGE);
    }
    // 小写先转成大写，字符表之外的字符一律拒绝
    char upperCode[CONFIRM_CODE_LENGTH + 1];
    for (size_t index = 0; index < CONFIRM_CODE_LENGTH; ++index) {
        upperCode[index] = ToUpperAscii(code.data[index]);
        if (!IsCodeCharacter(upperCode[index])) {
            return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, INVALID_CODE_MESSAGE);
        }
    }
    upperCode[CONFIRM_CODE_LENGTH] = '\0';

    char fileName[FILE_NAME_BYTES];
    ComputeFileName(upperCode, fileName);
    Base::Arena readArena(SCAN_ARENA_CHUNK_BYTES, SCAN_ARENA_MAX_BYTES);
    Base::TextBuffer content(readArena, MAX_STATE_CONTENT_BYTES);
    Base::Status readStatus = System::ReadStateFile(directory, fileName, content);
    if (!readStatus.IsOk()) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, INVALID_CODE_MESSAGE);
    }
    // 用过就删除；本次没删掉说明它已经被用过
    if (!System::RemoveStateFile(directory, fileName)) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, INVALID_CODE_MESSAGE);
    }

    ConfirmRecord record;
    if (!ParseStateContent(content.View(), record)) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, INVALID_CODE_MESSAGE);
    }
    // 到期时刻必须不早于 nowMs，也不能比 nowMs 大出有效期以上；nowMs 为负时直接拒绝
    if (nowMs < 0 || nowMs > record.expiresAtMs || record.expiresAtMs - nowMs > CONFIRM_LIFETIME_MS) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, INVALID_CODE_MESSAGE);
    }
    uint8_t boundDigest[Base::SHA256_BYTES];
    ComputeBoundDigest(toolName, boundText, boundDigest);
    if (!Base::ConstantTimeEquals(boundDigest, record.boundDigest, Base::SHA256_BYTES)) {
        return Base::Status::Fail(Base::StatusCode::PERMISSION_DENIED, CHANGED_MESSAGE);
    }
    return Base::Status::Ok();
}

}
