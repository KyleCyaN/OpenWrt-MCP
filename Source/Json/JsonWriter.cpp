// JSON 写入器实现：按调用顺序输出单行 JSON，转义文本并检查 UTF-8。
// SPDX-License-Identifier: GPL-3.0-only

#include "Json/JsonWriter.h"

namespace Json {

namespace {
// 结构非法的英文说明
const char* const INVALID_JSON_STRUCTURE_MESSAGE = "invalid JSON structure";

// 构造结构非法的错误
Base::Status InvalidStructure()
{
    return Base::Status::Fail(Base::StatusCode::INTERNAL, INVALID_JSON_STRUCTURE_MESSAGE);
}

// 十六进制数字表，小写
const char HEX_DIGITS[] = "0123456789abcdef";

// 替换非法 UTF-8 字节的 U+FFFD 编码
const char REPLACEMENT_CHARACTER[] = "\xEF\xBF\xBD";

// 判断是否为需要转义的控制字符：0x00 到 0x1F，0x7F 原样输出
bool IsControlCharacter(unsigned char value)
{
    return value < 0x20;
}

// 把控制字符转成转义文本，返回 2 或 6 个字符，不以 0 结尾
Base::TextView FormatControlEscape(unsigned char value, char (&text)[6])
{
    Base::TextView view;
    view.data = text;
    text[0] = '\\';
    switch (value) {
    case 0x08:
        text[1] = 'b';
        view.length = 2;
        return view;
    case 0x0C:
        text[1] = 'f';
        view.length = 2;
        return view;
    case 0x0A:
        text[1] = 'n';
        view.length = 2;
        return view;
    case 0x0D:
        text[1] = 'r';
        view.length = 2;
        return view;
    case 0x09:
        text[1] = 't';
        view.length = 2;
        return view;
    default:
        text[1] = 'u';
        text[2] = '0';
        text[3] = '0';
        text[4] = HEX_DIGITS[(value >> 4) & 0x0F];
        text[5] = HEX_DIGITS[value & 0x0F];
        view.length = 6;
        return view;
    }
}

// 判断后续 continuationCount 个字节是否都是 10xxxxxx 形式的续字节
bool HasContinuation(Base::TextView value, size_t start, size_t continuationCount)
{
    for (size_t index = 0; index < continuationCount; ++index) {
        if (start + index >= value.length) {
            return false;
        }
        if ((static_cast<unsigned char>(value.data[start + index]) & 0xC0) != 0x80) {
            return false;
        }
    }
    return true;
}

// 计算从 start 开始的一个 UTF-8 序列占用的字节数；
// 所有不合法的情况，包括过长编码、代理区、超出 U+10FFFF 和不完整的序列，都返回 0
size_t Utf8SequenceLength(Base::TextView value, size_t start)
{
    const unsigned char leading = static_cast<unsigned char>(value.data[start]);
    if (leading < 0x80) {
        return 1;
    }
    if (leading >= 0xC2 && leading <= 0xDF) {
        // 两字节序列，续字节范围由首字节保证
        return HasContinuation(value, start + 1, 1) ? 2 : 0;
    }
    if (leading >= 0xE0 && leading <= 0xEF) {
        if (!HasContinuation(value, start + 1, 2)) {
            return 0;
        }
        const unsigned char second = static_cast<unsigned char>(value.data[start + 1]);
        if (leading == 0xE0 && second < 0xA0) {
            // 过长编码
            return 0;
        }
        if (leading == 0xED && second > 0x9F) {
            // 落入代理区 U+D800 到 U+DFFF
            return 0;
        }
        return 3;
    }
    if (leading >= 0xF0 && leading <= 0xF4) {
        if (!HasContinuation(value, start + 1, 3)) {
            return 0;
        }
        const unsigned char second = static_cast<unsigned char>(value.data[start + 1]);
        if (leading == 0xF0 && second < 0x90) {
            // 过长编码
            return 0;
        }
        if (leading == 0xF4 && second > 0x8F) {
            // 大于 U+10FFFF
            return 0;
        }
        return 4;
    }
    // 0x80 到 0xC1、0xF5 到 0xFF 都不是合法的首字节
    return 0;
}
}

JsonWriter::JsonWriter(Base::TextBuffer& output)
{
    buffer = &output;
    for (size_t index = 0; index < MAX_DEPTH; ++index) {
        levels[index].isObject = false;
        levels[index].hasItem = false;
        levels[index].keyWritten = false;
    }
    depth = 0;
    rootWritten = false;
    firstError = Base::Status::Ok();
}

void JsonWriter::BeginObject()
{
    OpenLevel(true, "{");
}

void JsonWriter::EndObject()
{
    CloseLevel(true, "}");
}

void JsonWriter::BeginArray()
{
    OpenLevel(false, "[");
}

void JsonWriter::EndArray()
{
    CloseLevel(false, "]");
}

void JsonWriter::Key(const char* name)
{
    if (!firstError.IsOk()) {
        return;
    }
    if (depth == 0) {
        KeepError(InvalidStructure());
        return;
    }
    Level& level = levels[depth - 1];
    if (!level.isObject || level.keyWritten) {
        KeepError(InvalidStructure());
        return;
    }
    if (level.hasItem) {
        AppendText(Base::TextView::FromCString(","));
        if (!firstError.IsOk()) {
            return;
        }
    }
    AppendQuoted(Base::TextView::FromCString(name));
    if (!firstError.IsOk()) {
        return;
    }
    level.keyWritten = true;
}

void JsonWriter::Text(Base::TextView value)
{
    if (!BeforeValue()) {
        return;
    }
    AppendQuoted(value);
}

void JsonWriter::Int64(int64_t value)
{
    if (!BeforeValue()) {
        return;
    }
    // 失败时什么也不写
    KeepError(buffer->AppendInt64(value));
}

void JsonWriter::Uint64(uint64_t value)
{
    if (!BeforeValue()) {
        return;
    }
    // 失败时什么也不写
    KeepError(buffer->AppendUint64(value));
}

void JsonWriter::Bool(bool value)
{
    if (!BeforeValue()) {
        return;
    }
    AppendText(Base::TextView::FromCString(value ? "true" : "false"));
}

void JsonWriter::Null()
{
    if (!BeforeValue()) {
        return;
    }
    AppendText(Base::TextView::FromCString("null"));
}

void JsonWriter::Raw(Base::TextView validJson)
{
    if (!BeforeValue()) {
        return;
    }
    if (validJson.length == 0) {
        KeepError(InvalidStructure());
        return;
    }
    AppendText(validJson);
}

Base::Status JsonWriter::Finish()
{
    if (!firstError.IsOk()) {
        return firstError;
    }
    if (depth != 0 || !rootWritten) {
        return InvalidStructure();
    }
    return Base::Status::Ok();
}

bool JsonWriter::BeforeValue()
{
    if (!firstError.IsOk()) {
        return false;
    }
    if (depth == 0) {
        if (rootWritten) {
            KeepError(InvalidStructure());
            return false;
        }
        rootWritten = true;
        return true;
    }
    Level& level = levels[depth - 1];
    if (level.isObject) {
        // 对象里必须先写 Key
        if (!level.keyWritten) {
            KeepError(InvalidStructure());
            return false;
        }
        AppendText(Base::TextView::FromCString(":"));
        if (!firstError.IsOk()) {
            return false;
        }
        level.keyWritten = false;
        level.hasItem = true;
        return true;
    }
    if (level.hasItem) {
        AppendText(Base::TextView::FromCString(","));
        if (!firstError.IsOk()) {
            return false;
        }
    }
    level.hasItem = true;
    return true;
}

void JsonWriter::OpenLevel(bool isObject, const char* bracket)
{
    if (!BeforeValue()) {
        return;
    }
    if (depth >= MAX_DEPTH) {
        KeepError(InvalidStructure());
        return;
    }
    AppendText(Base::TextView::FromCString(bracket));
    if (!firstError.IsOk()) {
        return;
    }
    Level& level = levels[depth];
    level.isObject = isObject;
    level.hasItem = false;
    level.keyWritten = false;
    ++depth;
}

void JsonWriter::CloseLevel(bool isObject, const char* bracket)
{
    if (!firstError.IsOk()) {
        return;
    }
    if (depth == 0) {
        KeepError(InvalidStructure());
        return;
    }
    Level& level = levels[depth - 1];
    // 类型不匹配或对象里还有没写值的 Key
    if (level.isObject != isObject || level.keyWritten) {
        KeepError(InvalidStructure());
        return;
    }
    --depth;
    AppendText(Base::TextView::FromCString(bracket));
}

void JsonWriter::AppendText(Base::TextView value)
{
    if (firstError.IsOk() && value.length > 0) {
        KeepError(buffer->Append(value));
    }
}

void JsonWriter::AppendQuoted(Base::TextView value)
{
    AppendText(Base::TextView::FromCString("\""));
    size_t index = 0;
    while (index < value.length && firstError.IsOk()) {
        const unsigned char current = static_cast<unsigned char>(value.data[index]);
        if (current == '"' || current == '\\') {
            const char escaped[2] = {'\\', static_cast<char>(current)};
            Base::TextView view;
            view.data = escaped;
            view.length = 2;
            AppendText(view);
            ++index;
            continue;
        }
        if (IsControlCharacter(current)) {
            char escaped[6];
            AppendText(FormatControlEscape(current, escaped));
            ++index;
            continue;
        }
        if (current < 0x80) {
            // 连续的普通字节合并成一次追加
            const size_t runStart = index;
            while (index < value.length) {
                const unsigned char next = static_cast<unsigned char>(value.data[index]);
                if (next >= 0x80 || next == '"' || next == '\\' || IsControlCharacter(next)) {
                    break;
                }
                ++index;
            }
            Base::TextView run;
            run.data = value.data + runStart;
            run.length = index - runStart;
            AppendText(run);
            continue;
        }
        const size_t sequenceLength = Utf8SequenceLength(value, index);
        if (sequenceLength == 0) {
            // 非法序列只替换当前这一个字节，然后从下一个字节继续
            AppendText(Base::TextView::FromCString(REPLACEMENT_CHARACTER));
            ++index;
            continue;
        }
        Base::TextView sequence;
        sequence.data = value.data + index;
        sequence.length = sequenceLength;
        AppendText(sequence);
        index += sequenceLength;
    }
    AppendText(Base::TextView::FromCString("\""));
}

void JsonWriter::KeepError(Base::Status status)
{
    if (firstError.IsOk() && !status.IsOk()) {
        firstError = status;
    }
}

}
