// 计划任务解析、下次执行时间和命令遮蔽的单元测试。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/TextView.h"
#include "Platform/CronSchedule.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

using Base::Arena;
using Base::Array;
using Base::TextView;
using Platform::CronEntry;

namespace {
// 内存池的块大小与总量上限
const size_t CHUNK_BYTES = 4096;
const size_t MAX_BYTES = 1048576;
const size_t ZONE_BYTES = 128;

// 2026-12-28 10:30:00 UTC，星期一
const int64_t MONDAY = 1798453800;

// 由常量文本构造视图的简写
TextView View(const char* text)
{
    return TextView::FromCString(text);
}

// 临时设置时区，析构时还原
class TimeZone {
public:
    explicit TimeZone(const char* zone)
    {
        const char* old = getenv("TZ");
        hadZone = old != nullptr;
        if (hadZone) {
            const int written = snprintf(previous, sizeof(previous), "%s", old);
            hadZone = written >= 0 && static_cast<size_t>(written) < sizeof(previous);
        }
        CHECK(setenv("TZ", zone, 1) == 0);
        tzset();
    }
    ~TimeZone()
    {
        if (hadZone) {
            CHECK(setenv("TZ", previous, 1) == 0);
        } else {
            CHECK(unsetenv("TZ") == 0);
        }
        tzset();
    }
    TimeZone(const TimeZone&) = delete;
    TimeZone& operator=(const TimeZone&) = delete;

private:
    char previous[ZONE_BYTES];
    bool hadZone;
};

// 解析单行 crontab 并求下次执行时间；没有时返回 0
int64_t Next(const char* line, int64_t now)
{
    Arena arena(CHUNK_BYTES, MAX_BYTES);
    Array<CronEntry> entries(arena);
    CHECK(Platform::ParseCrontab(arena, View(line), entries).IsOk());
    CHECK_UINT(1, entries.Count());
    int64_t next = 0;
    if (entries.Count() != 1 || !Platform::NextRun(entries.At(0).when, now, next)) {
        return 0;
    }
    return next;
}
}

TEST_CASE(CronScheduleParsesLines)
{
    Arena arena(CHUNK_BYTES, MAX_BYTES);
    Array<CronEntry> entries(arena);
    CHECK(Platform::ParseCrontab(arena, View(
        "# comment\n"
        "  # indented comment\n"
        "MAILTO=someone\n"
        "PATH=/usr/bin:/bin\n"
        "*/15 1-3 * jan,MAR mon-fri /bin/a --x # y\n"
        "* * * * *\n"
        "* * * * * #nothing\n"
        "@reboot /bin/boot now\n"
        "@daily /bin/day\n"
        "@often /bin/no\n"
        "0 0 * * * /bin/long \\\n"
        "  tail\n"),
        entries).IsOk());
    CHECK_UINT(4, entries.Count());
    const CronEntry& first = entries.At(0);
    CHECK(first.schedule.Equals(View("*/15 1-3 * jan,MAR mon-fri")));
    CHECK(first.command.Equals(View("/bin/a --x # y")));
    CHECK_UINT(0x0eU, first.when.hours);
    CHECK_UINT(0x05U, first.when.months);
    CHECK_UINT(0x3eU, first.when.weekdays);
    // 只有星期有限制时，日期字段被清空
    CHECK_UINT(0, first.when.days);
    CHECK(entries.At(1).isReboot);
    CHECK(entries.At(1).command.Equals(View("/bin/boot now")));
    CHECK(entries.At(2).isSpecial);
    CHECK(!entries.At(2).isReboot);
    CHECK(entries.At(2).schedule.Equals(View("@daily")));
    CHECK(entries.At(3).command.Equals(View("/bin/long   tail")));
}

TEST_CASE(CronScheduleComputesNextRun)
{
    const TimeZone zone("UTC0");
    CHECK_INT(1798454700, Next("*/15 * * * * c", MONDAY));
    CHECK_INT(1798540200, Next("30 10 * * * c", MONDAY));
    CHECK_INT(1798534800, Next("0 9 * * * c", MONDAY));
    CHECK_INT(1798761600, Next("0 0 1 * * c", MONDAY));
    // 日和星期都有限制时任一匹配即可
    CHECK_INT(1798761600, Next("0 0 13 * fri c", MONDAY));
    CHECK_INT(1798761600, Next("@yearly c", MONDAY));
    CHECK_INT(0, Next("0 0 31 2 * c", MONDAY));
    CHECK_INT(0, Next("0 0 29 2 * c", MONDAY));
    CHECK_INT(0, Next("x * * * * c", MONDAY));
}

TEST_CASE(CronScheduleSkipsMissingLocalTime)
{
    const TimeZone zone("CET-1CEST,M3.5.0,M10.5.0/3");
    // 2027-03-28 的 02:30 不存在，下一次是 3 月 29 日
    CHECK_INT(1806280200, Next("30 2 * * * c", 1806188400));
}

TEST_CASE(CronScheduleRedactsCommands)
{
    Arena arena(CHUNK_BYTES, MAX_BYTES);
    TextView result = View("");
    CHECK(Platform::RedactCronCommand(arena, View("curl -u admin:hunter2 --password 'two words' http://example.com/"),
        1024, result).IsOk());
    size_t position = 0;
    CHECK(!result.Find(View("hunter2"), position));
    CHECK(!result.Find(View("two"), position));
    CHECK(!result.Find(View("words"), position));
    CHECK(result.Find(View("curl"), position));
}
