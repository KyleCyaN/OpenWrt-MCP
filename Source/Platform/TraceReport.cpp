// strace 输出解析实现。
// SPDX-License-Identifier: GPL-3.0-only
#include "Platform/TraceReport.h"

#include <limits.h>

namespace {

bool IsDigit(char ch)
{
    return ch >= '0' && ch <= '9';
}

bool IsNameChar(char ch)
{
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
           (ch >= '0' && ch <= '9') || ch == '_';
}

bool IsErrorNameChar(char ch)
{
    return (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_';
}

// 解析行首可选的 "[pid 123] " 或 "123 " 前缀
void StripPidPrefix(Base::TextView& line, int& processId)
{
    processId = 0;
    Base::TextView trimmed = line.Trim();
    if (trimmed.StartsWith(Base::TextView::FromCString("[pid"))) {
        size_t pos = 4;
        while (pos < trimmed.length && trimmed.data[pos] == ' ') {
            ++pos;
        }
        size_t digitStart = pos;
        while (pos < trimmed.length && IsDigit(trimmed.data[pos])) {
            ++pos;
        }
        if (pos > digitStart && pos < trimmed.length && trimmed.data[pos] == ']') {
            int64_t parsedPid = 0;
            if (trimmed.Slice(digitStart, pos - digitStart).ParseInt64(parsedPid) &&
                parsedPid > 0 && parsedPid <= INT_MAX) {
                processId = static_cast<int>(parsedPid);
                line = trimmed.Slice(pos + 1, trimmed.length - (pos + 1)).Trim();
                return;
            }
        }
    }

    size_t pos = 0;
    while (pos < trimmed.length && IsDigit(trimmed.data[pos])) {
        ++pos;
    }
    if (pos > 0 && pos < trimmed.length && trimmed.data[pos] == ' ') {
        int64_t parsedPid = 0;
        if (trimmed.Slice(0, pos).ParseInt64(parsedPid) &&
            parsedPid > 0 && parsedPid <= INT_MAX) {
            processId = static_cast<int>(parsedPid);
            line = trimmed.Slice(pos + 1, trimmed.length - (pos + 1)).Trim();
            return;
        }
    }

    line = trimmed;
}

// 解析末尾可选的 <0.000123> 耗时
int64_t StripDuration(Base::TextView& text)
{
    text = text.Trim();
    if (text.length < 3 || text.data[text.length - 1] != '>') {
        return -1;
    }
    size_t openPos = text.length - 1;
    while (openPos > 0 && text.data[openPos - 1] != '<') {
        --openPos;
    }
    if (openPos == 0) {
        return -1;
    }
    Base::TextView inside = text.Slice(openPos, text.length - 1 - openPos);
    size_t dotPos = 0;
    if (!inside.Find(Base::TextView::FromCString("."), dotPos)) {
        return -1;
    }
    Base::TextView secPart = inside.Slice(0, dotPos);
    Base::TextView fracPart = inside.Slice(dotPos + 1, inside.length - dotPos - 1);
    if (secPart.length == 0 || fracPart.length == 0 || fracPart.length > 6) {
        return -1;
    }
    uint64_t seconds = 0;
    if (!secPart.ParseUint64(seconds) || seconds > 1000000ULL) {
        return -1;
    }
    uint64_t micros = 0;
    for (size_t index = 0; index < 6; ++index) {
        micros *= 10;
        if (index < fracPart.length) {
            char ch = fracPart.data[index];
            if (!IsDigit(ch)) {
                return -1;
            }
            micros += static_cast<uint64_t>(ch - '0');
        }
    }
    text = text.Slice(0, openPos - 1).Trim();
    return static_cast<int64_t>(seconds * 1000000ULL + micros);
}

void ParseResultAndError(Base::TextView rhs, Base::TextView& result, Base::TextView& errorName)
{
    rhs = rhs.Trim();
    errorName = {nullptr, 0};
    if (rhs.StartsWith(Base::TextView::FromCString("-1 "))) {
        result = rhs.Slice(0, 2);
        Base::TextView after = rhs.Slice(3, rhs.length - 3).Trim();
        size_t errLen = 0;
        while (errLen < after.length && IsErrorNameChar(after.data[errLen])) {
            ++errLen;
        }
        if (errLen > 0) {
            errorName = after.Slice(0, errLen);
        }
        return;
    }
    result = rhs;
}

int CompareTextView(Base::TextView left, Base::TextView right)
{
    size_t minLen = left.length < right.length ? left.length : right.length;
    for (size_t index = 0; index < minLen; ++index) {
        unsigned char a = static_cast<unsigned char>(left.data[index]);
        unsigned char b = static_cast<unsigned char>(right.data[index]);
        if (a < b) {
            return -1;
        }
        if (a > b) {
            return 1;
        }
    }
    if (left.length < right.length) {
        return -1;
    }
    if (left.length > right.length) {
        return 1;
    }
    return 0;
}

[[nodiscard]] Base::Status RecordCount(Base::Array<Platform::TraceCount>& counts, const Platform::TraceCall& call)
{
    for (size_t index = 0; index < counts.Count(); ++index) {
        Platform::TraceCount& entry = counts.At(index);
        if (entry.name.Equals(call.name)) {
            ++entry.calls;
            if (call.errorName.length > 0) {
                ++entry.errors;
            }
            if (call.durationMicroseconds > 0) {
                entry.microseconds += static_cast<uint64_t>(call.durationMicroseconds);
            }
            return Base::Status::Ok();
        }
    }
    Platform::TraceCount newEntry = {};
    newEntry.name = call.name;
    newEntry.calls = 1;
    newEntry.errors = call.errorName.length > 0 ? 1ULL : 0ULL;
    newEntry.microseconds = call.durationMicroseconds > 0 ? static_cast<uint64_t>(call.durationMicroseconds) : 0ULL;
    return counts.Push(newEntry);
}

void SortCounts(Base::Array<Platform::TraceCount>& counts)
{
    size_t count = counts.Count();
    for (size_t outerIndex = 1; outerIndex < count; ++outerIndex) {
        Platform::TraceCount key = counts.At(outerIndex);
        size_t innerIndex = outerIndex;
        while (innerIndex > 0) {
            const Platform::TraceCount& prev = counts.At(innerIndex - 1);
            bool swap = false;
            if (prev.calls < key.calls) {
                swap = true;
            } else if (prev.calls == key.calls && CompareTextView(prev.name, key.name) > 0) {
                swap = true;
            }
            if (!swap) {
                break;
            }
            counts.At(innerIndex) = prev;
            --innerIndex;
        }
        counts.At(innerIndex) = key;
    }
}

}  // namespace

namespace Platform {

Base::Status ParseTrace(Base::Arena& arena, Base::TextView text, size_t maximumCalls, Base::Array<TraceCall>& calls, Base::Array<TraceCount>& counts, size_t& skippedLines)
{
    (void)arena;
    skippedLines = 0;

    size_t pos = 0;
    while (pos < text.length) {
        size_t lineEnd = pos;
        while (lineEnd < text.length && text.data[lineEnd] != '\n') {
            ++lineEnd;
        }
        Base::TextView line = text.Slice(pos, lineEnd - pos).Trim();
        pos = (lineEnd < text.length) ? lineEnd + 1 : lineEnd;

        if (line.length == 0) {
            continue;
        }

        int processId = 0;
        StripPidPrefix(line, processId);
        if (line.length == 0) {
            continue;
        }

        if (line.StartsWith(Base::TextView::FromCString("+++ exited")) ||
            line.StartsWith(Base::TextView::FromCString("--- SIG"))) {
            continue;
        }

        if (line.EndsWith(Base::TextView::FromCString("<unfinished ...>"))) {
            continue;
        }

        // 处理 "<... name resumed> ..."
        if (line.StartsWith(Base::TextView::FromCString("<... "))) {
            size_t resumedPos = 0;
            if (!line.Find(Base::TextView::FromCString(" resumed>"), resumedPos) || resumedPos <= 5) {
                ++skippedLines;
                continue;
            }
            Base::TextView name = line.Slice(5, resumedPos - 5).Trim();
            if (name.length == 0) {
                ++skippedLines;
                continue;
            }
            Base::TextView rest = line.Slice(resumedPos + 9, line.length - (resumedPos + 9));
            size_t eqPos = 0;
            if (!rest.Find(Base::TextView::FromCString(" = "), eqPos)) {
                ++skippedLines;
                continue;
            }
            Base::TextView rhs = rest.Slice(eqPos + 3, rest.length - (eqPos + 3));
            int64_t durationUs = StripDuration(rhs);
            TraceCall call = {};
            call.processId = processId;
            call.name = name;
            call.arguments = {nullptr, 0};
            call.durationMicroseconds = durationUs;
            ParseResultAndError(rhs, call.result, call.errorName);

            Base::Status status = RecordCount(counts, call);
            if (!status.IsOk()) {
                return status;
            }
            if (calls.Count() < maximumCalls) {
                status = calls.Push(call);
                if (!status.IsOk()) {
                    return status;
                }
            }
            continue;
        }

        // 普通行：name(args) = result ...
        size_t nameEnd = 0;
        while (nameEnd < line.length && IsNameChar(line.data[nameEnd])) {
            ++nameEnd;
        }
        if (nameEnd == 0 || nameEnd >= line.length || line.data[nameEnd] != '(') {
            ++skippedLines;
            continue;
        }
        Base::TextView name = line.Slice(0, nameEnd);

        // 匹配括号，忽略引号内的内容
        size_t argStart = nameEnd + 1;
        size_t scan = argStart;
        int depth = 1;
        bool inDouble = false;
        bool inSingle = false;
        bool escaped = false;
        while (scan < line.length && depth > 0) {
            char ch = line.data[scan];
            if (escaped) {
                escaped = false;
            } else if ((inDouble || inSingle) && ch == '\\') {
                escaped = true;
            } else if (!inSingle && ch == '"') {
                inDouble = !inDouble;
            } else if (!inDouble && ch == '\'') {
                inSingle = !inSingle;
            } else if (!inDouble && !inSingle) {
                if (ch == '(') {
                    ++depth;
                } else if (ch == ')') {
                    --depth;
                    if (depth == 0) {
                        break;
                    }
                }
            }
            ++scan;
        }
        if (depth != 0 || scan >= line.length) {
            ++skippedLines;
            continue;
        }

        Base::TextView arguments = line.Slice(argStart, scan - argStart);
        Base::TextView afterParen = line.Slice(scan + 1, line.length - (scan + 1)).Trim();
        if (!afterParen.StartsWith(Base::TextView::FromCString("= "))) {
            ++skippedLines;
            continue;
        }
        Base::TextView rhs = afterParen.Slice(2, afterParen.length - 2);
        int64_t durationUs = StripDuration(rhs);

        TraceCall call = {};
        call.processId = processId;
        call.name = name;
        call.arguments = arguments;
        call.durationMicroseconds = durationUs;
        ParseResultAndError(rhs, call.result, call.errorName);

        Base::Status status = RecordCount(counts, call);
        if (!status.IsOk()) {
            return status;
        }
        if (calls.Count() < maximumCalls) {
            status = calls.Push(call);
            if (!status.IsOk()) {
                return status;
            }
        }
    }

    SortCounts(counts);
    return Base::Status::Ok();
}

}  // namespace Platform
