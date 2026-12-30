// 计划任务解析：按 BusyBox crond 的语法解析 crontab，计算下次执行时间，并遮蔽命令里的密码。
// SPDX-License-Identifier: GPL-3.0-only

#pragma once

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"

#include <stdint.h>

namespace Platform {

// 五个时间字段的位图，第 n 位表示值 n
struct CronSchedule {
    // 0 到 59
    uint64_t minutes;
    // 0 到 23
    uint64_t hours;
    // 0 到 31，实际日期从 1 开始
    uint64_t days;
    // 0 到 11，对应一月到十二月
    uint64_t months;
    // 0 到 6，0 是星期日
    uint64_t weekdays;
};

// crontab 里的一个任务；注释行和变量行不在其中
struct CronEntry {
    // 原样的时间部分，如 "0 4 * * *" 或 "@daily"
    Base::TextView schedule;
    // 原样的命令，返回给用户前必须遮蔽
    Base::TextView command;
    // @reboot 任务，没有按时间计算的下次执行
    bool isReboot;
    // @ 开头的别名，只有启用 FEATURE_CROND_SPECIAL_TIMES 的 crond 才支持
    bool isSpecial;
    CronSchedule when;
};

// 解析一个 crontab 的内容，任务按出现顺序放入 entries，文本复制到 arena
[[nodiscard]] Base::Status ParseCrontab(Base::Arena& arena, Base::TextView text, Base::Array<CronEntry>& entries);

// 按设备本地时间求严格晚于 nowSeconds 的下次执行时刻（Unix 秒）；366 天内没有时返回 false
bool NextRun(const CronSchedule& schedule, int64_t nowSeconds, int64_t& nextSeconds);

// 遮蔽命令里的密码、令牌和带账号的地址；maxBytes 是结果上限
[[nodiscard]] Base::Status RedactCronCommand(Base::Arena& arena, Base::TextView command, size_t maxBytes, Base::TextView& result);

}
