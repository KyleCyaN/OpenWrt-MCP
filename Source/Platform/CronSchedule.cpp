// 计划任务解析实现，字段规则照 BusyBox miscutils/crond.c 的 ParseField 和 FixDayDow。
// SPDX-License-Identifier: GPL-3.0-only

#include "Platform/CronSchedule.h"

#include "Base/TextBuffer.h"
#include "Policy/Redactor.h"
#include "Tools/ToolSupport.h"

#include <stddef.h>
#include <time.h>

namespace Platform {

namespace {
// 解析数量与数值上限
const size_t MAX_ENTRIES = 512;
const size_t SCHEDULE_FIELDS = 5;
const size_t SCHEDULE_LIMIT = 256;
const int MAX_NUMBER = 1000000;
// BusyBox 填充字段时的最大循环次数
const int FILL_FAILSAFE = 1024;

// 全部取值都选中时的位图，用来判断日和星期是否有限制
const uint64_t ALL_DAYS = 0xffffffffU;
const uint64_t ALL_WEEKDAYS = 0x7f;

// 下次执行最多向后查找的天数
const int SEARCH_DAYS = 366;
const int64_t DAY_SECONDS = 86400;

const char* const MONTH_NAMES = "janfebmaraprmayjunjulaugsepoctnovdec";
const char* const WEEKDAY_NAMES = "sunmontuewedthufrisat";
const char* const OUT_OF_MEMORY_MESSAGE = "out of request memory";

// @ 别名与对应的五个字段；reboot 没有时间
struct Alias {
    const char* name;
    const char* fields[SCHEDULE_FIELDS];
};

const Alias ALIASES[] = {
    { "@yearly", { "0", "0", "1", "1", "*" } },
    { "@annually", { "0", "0", "1", "1", "*" } },
    { "@monthly", { "0", "0", "1", "*", "*" } },
    { "@weekly", { "0", "0", "*", "*", "0" } },
    { "@daily", { "0", "0", "*", "*", "*" } },
    { "@midnight", { "0", "0", "*", "*", "*" } },
    { "@hourly", { "0", "*", "*", "*", "*" } },
};

// 常量文本视图
Base::TextView Text(const char* value)
{
    return Base::TextView::FromCString(value);
}

bool IsBlank(char value)
{
    return value == ' ' || value == '\t';
}

bool IsDigitCharacter(char value)
{
    return value >= '0' && value <= '9';
}

// 从 position 读十进制数，超大时停在上限；没有数字时返回 0
int ReadNumber(Base::TextView field, size_t& position)
{
    int value = 0;
    while (position < field.length && IsDigitCharacter(field.data[position])) {
        if (value < MAX_NUMBER) {
            value = value * 10 + (field.data[position] - '0');
        }
        ++position;
    }
    return value;
}

// 在三字母名称表里匹配 position 处的文字，返回下标；没有匹配返回 -1
int MatchName(Base::TextView field, size_t position, const char* names)
{
    if (names == nullptr) {
        return -1;
    }
    const Base::TextView rest = field.Slice(position, 3);
    const Base::TextView table = Text(names);
    for (size_t index = 0; index + 3 <= table.length; index += 3) {
        if (rest.EqualsIgnoreCase(table.Slice(index, 3))) {
            return static_cast<int>(index / 3);
        }
    }
    return -1;
}

// 与 BusyBox 一样解析一个字段：出错时保留已经选中的值
uint64_t ParseField(Base::TextView field, int modulus, int offset, const char* names)
{
    uint64_t mask = 0;
    size_t position = 0;
    int first = -1;
    int last = -1;
    while (true) {
        int step = 0;
        if (position < field.length && field.data[position] == '*') {
            first = 0;
            last = modulus - 1;
            step = 1;
            ++position;
        } else if (position < field.length && IsDigitCharacter(field.data[position])) {
            const int value = ReadNumber(field, position) + offset;
            if (first < 0) {
                first = value;
            } else {
                last = value;
            }
            step = 1;
        } else {
            const int value = MatchName(field, position, names);
            if (value >= 0) {
                position += 3;
                if (first < 0) {
                    first = value;
                } else {
                    last = value;
                }
                step = 1;
            }
        }
        if (step == 0) {
            return mask;
        }
        if (position < field.length && field.data[position] == '-' && last < 0) {
            ++position;
            continue;
        }
        if (last < 0) {
            last = first;
        }
        if (position < field.length && field.data[position] == '/') {
            ++position;
            step = ReadNumber(field, position);
        }
        // 月份写 0 时原实现越界写内存，这里当作什么也不选
        if (first < 0) {
            return mask;
        }
        int current = first - 1;
        int countdown = 1;
        int failsafe = FILL_FAILSAFE;
        do {
            current = (current + 1) % modulus;
            if (--countdown == 0) {
                mask |= static_cast<uint64_t>(1) << current;
                countdown = step;
            }
            if (--failsafe == 0) {
                return mask;
            }
        } while (current != last);
        if (position >= field.length || field.data[position] != ',') {
            return mask;
        }
        ++position;
        first = -1;
        last = -1;
    }
}

// 由五个字段构造时间表；日和星期只有一个有限制时清掉另一个
CronSchedule BuildSchedule(const Base::TextView* fields)
{
    CronSchedule when = {};
    when.minutes = ParseField(fields[0], 60, 0, nullptr);
    when.hours = ParseField(fields[1], 24, 0, nullptr);
    when.days = ParseField(fields[2], 32, 0, nullptr);
    when.months = ParseField(fields[3], 12, -1, MONTH_NAMES);
    when.weekdays = ParseField(fields[4], 7, 0, WEEKDAY_NAMES);
    const bool weekUsed = when.weekdays != ALL_WEEKDAYS;
    const bool daysUsed = when.days != ALL_DAYS;
    if (weekUsed != daysUsed) {
        if (weekUsed) {
            when.days = 0;
        } else {
            when.weekdays = 0;
        }
    }
    return when;
}

// 取下一个单词；以 # 开头的单词之后全部忽略
bool NextWord(Base::TextView& rest, Base::TextView& word)
{
    size_t start = 0;
    while (start < rest.length && IsBlank(rest.data[start])) {
        ++start;
    }
    if (start >= rest.length || rest.data[start] == '#') {
        rest = rest.Slice(rest.length, 0);
        return false;
    }
    size_t end = start;
    while (end < rest.length && !IsBlank(rest.data[end])) {
        ++end;
    }
    word = rest.Slice(start, end - start);
    rest = rest.Slice(end, rest.length);
    return true;
}

// 解析一行，是任务时写入 entry 并返回 true；内存不足时 failed 为 true
bool ParseLine(Base::Arena& arena, Base::TextView line, CronEntry& entry, bool& failed)
{
    Base::TextView rest = line;
    Base::TextView fields[SCHEDULE_FIELDS] = {};
    if (!NextWord(rest, fields[0]) || fields[0].StartsWith(Text("MAILTO="))
        || fields[0].StartsWith(Text("SHELL=")) || fields[0].StartsWith(Text("PATH="))) {
        return false;
    }
    entry = {};
    Base::TextBuffer schedule(arena, SCHEDULE_LIMIT);
    // 超长的时间部分按缓冲上限截短
    (void)schedule.Append(fields[0]);
    if (fields[0].StartsWith(Text("@"))) {
        entry.isSpecial = true;
        entry.isReboot = fields[0].Equals(Text("@reboot"));
        bool known = entry.isReboot;
        for (const Alias& alias : ALIASES) {
            if (fields[0].Equals(Text(alias.name))) {
                Base::TextView values[SCHEDULE_FIELDS];
                for (size_t index = 0; index < SCHEDULE_FIELDS; ++index) {
                    values[index] = Text(alias.fields[index]);
                }
                entry.when = BuildSchedule(values);
                known = true;
            }
        }
        if (!known) {
            return false;
        }
    } else {
        for (size_t index = 1; index < SCHEDULE_FIELDS; ++index) {
            if (!NextWord(rest, fields[index])) {
                return false;
            }
            (void)schedule.Append(Text(" "));
            (void)schedule.Append(fields[index]);
        }
        entry.when = BuildSchedule(fields);
    }
    const Base::TextView command = rest.Trim();
    if (command.length == 0 || command.data[0] == '#') {
        return false;
    }
    entry.schedule = schedule.View();
    entry.command = Tools::CopyText(arena, command);
    failed = entry.command.data == nullptr;
    return !failed;
}

// 取下一个物理行
bool NextPhysicalLine(Base::TextView& rest, Base::TextView& line)
{
    if (rest.length == 0) {
        return false;
    }
    size_t end = 0;
    if (rest.Find(Text("\n"), end)) {
        line = rest.Slice(0, end);
        rest = rest.Slice(end + 1, rest.length);
    } else {
        line = rest;
        rest = rest.Slice(rest.length, 0);
    }
    return true;
}

// 把命令按空白分词，引号内的空白不分开
Base::Status SplitCommand(Base::TextView command, Base::Array<Base::TextView>& words)
{
    size_t position = 0;
    while (position < command.length) {
        if (IsBlank(command.data[position])) {
            ++position;
            continue;
        }
        const size_t start = position;
        char quote = 0;
        while (position < command.length && (quote != 0 || !IsBlank(command.data[position]))) {
            const char value = command.data[position];
            if (value == '\\' && quote != '\'' && position + 1 < command.length) {
                ++position;
            } else if (quote == 0 && (value == '"' || value == '\'')) {
                quote = value;
            } else if (value == quote) {
                quote = 0;
            }
            ++position;
        }
        const Base::Status status = words.Push(command.Slice(start, position - start));
        if (!status.IsOk()) {
            return status;
        }
    }
    return Base::Status::Ok();
}

// 在一天里找第一个晚于 now 的执行时刻；day 是这一天正午归一化后的时间
bool FindInDay(const CronSchedule& schedule, const struct tm& day, int startHour, int64_t now, int64_t& found)
{
    for (int hour = startHour; hour < 24; ++hour) {
        if (((schedule.hours >> hour) & 1) == 0) {
            continue;
        }
        for (int minute = 0; minute < 60; ++minute) {
            if (((schedule.minutes >> minute) & 1) == 0) {
                continue;
            }
            bool matched = false;
            // 夏令时回拨时同一本地时间出现两次，两种都试，取较早的
            for (int isDst = 0; isDst <= 1; ++isDst) {
                struct tm candidate = day;
                candidate.tm_hour = hour;
                candidate.tm_min = minute;
                candidate.tm_sec = 0;
                candidate.tm_isdst = isDst;
                const time_t moment = mktime(&candidate);
                struct tm check = {};
                // 拨快时跳过的时间换算回来对不上，crond 也不会执行
                if (moment == static_cast<time_t>(-1) || localtime_r(&moment, &check) == nullptr
                    || check.tm_hour != hour || check.tm_min != minute) {
                    continue;
                }
                const int64_t seconds = static_cast<int64_t>(moment);
                if (seconds > now && (!matched || seconds < found)) {
                    found = seconds;
                    matched = true;
                }
            }
            if (matched) {
                return true;
            }
        }
    }
    return false;
}
}

Base::Status ParseCrontab(Base::Arena& arena, Base::TextView text, Base::Array<CronEntry>& entries)
{
    Base::TextView rest = text;
    Base::TextView line;
    while (entries.Count() < MAX_ENTRIES && NextPhysicalLine(rest, line)) {
        // 行尾反斜杠表示与下一行相连
        if (line.EndsWith(Text("\\"))) {
            Base::TextBuffer joined(arena, text.length);
            bool continued = true;
            while (continued) {
                continued = line.EndsWith(Text("\\"));
                const Base::TextView part = continued ? line.Slice(0, line.length - 1) : line;
                if (!joined.Append(part).IsOk()) {
                    return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
                }
                if (continued && !NextPhysicalLine(rest, line)) {
                    break;
                }
            }
            line = joined.View();
        }
        CronEntry entry = {};
        bool failed = false;
        if (ParseLine(arena, line, entry, failed)) {
            const Base::Status status = entries.Push(entry);
            if (!status.IsOk()) {
                return status;
            }
        }
        if (failed) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
    }
    return Base::Status::Ok();
}

bool NextRun(const CronSchedule& schedule, int64_t nowSeconds, int64_t& nextSeconds)
{
    if (schedule.minutes == 0 || schedule.hours == 0) {
        return false;
    }
    const time_t now = static_cast<time_t>(nowSeconds);
    struct tm today = {};
    if (localtime_r(&now, &today) == nullptr) {
        return false;
    }
    for (int offset = 0; offset <= SEARCH_DAYS; ++offset) {
        struct tm day = today;
        day.tm_mday += offset;
        day.tm_hour = 12;
        day.tm_min = 0;
        day.tm_sec = 0;
        day.tm_isdst = -1;
        if (mktime(&day) == static_cast<time_t>(-1)) {
            return false;
        }
        const bool dayMatches = ((schedule.days >> day.tm_mday) & 1) != 0 || ((schedule.weekdays >> day.tm_wday) & 1) != 0;
        if (((schedule.months >> day.tm_mon) & 1) == 0 || !dayMatches) {
            continue;
        }
        // 今天从上一个小时开始找，容许夏令时偏差
        const int startHour = offset == 0 && today.tm_hour > 0 ? today.tm_hour - 1 : 0;
        int64_t found = 0;
        if (FindInDay(schedule, day, startHour, nowSeconds, found)) {
            if (found - nowSeconds > SEARCH_DAYS * DAY_SECONDS) {
                return false;
            }
            nextSeconds = found;
            return true;
        }
    }
    return false;
}

Base::Status RedactCronCommand(Base::Arena& arena, Base::TextView command, size_t maxBytes, Base::TextView& result)
{
    // 先整体遮蔽（处理带引号的赋值和地址），再按参数遮蔽
    Base::TextView whole = Text("");
    Base::Status status = Policy::RedactText(arena, command, whole);
    if (!status.IsOk()) {
        return status;
    }
    Base::Array<Base::TextView> words(arena);
    status = SplitCommand(whole, words);
    if (!status.IsOk()) {
        return status;
    }
    // curl 一类的 "-u 用户:密码" 通用规则认不出，这里单独处理
    for (size_t index = 0; index < words.Count(); ++index) {
        const Base::TextView word = words.At(index);
        size_t colon = 0;
        const bool isUserOption = word.Equals(Text("-u")) || word.Equals(Text("--user"));
        if (isUserOption && index + 1 < words.Count() && words.At(index + 1).Find(Text(":"), colon)) {
            words.At(index + 1) = Text(Policy::REDACTED_TEXT);
        } else if (word.StartsWith(Text("--user=")) && word.Find(Text(":"), colon)) {
            words.At(index) = Text("--user=***");
        }
    }
    return Policy::RedactCommandLine(arena, words, maxBytes, result);
}

}
