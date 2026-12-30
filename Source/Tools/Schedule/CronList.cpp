// cron_list 工具：列出 /etc/crontabs 里的计划任务和下次执行时间。
// SPDX-License-Identifier: GPL-3.0-only

#include "Tools/Tool.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "Platform/CronSchedule.h"
#include "Policy/Redactor.h"
#include "System/FileReader.h"
#include "Tools/ToolSupport.h"

#include <dirent.h>
#include <pwd.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

namespace Tools::CronList {

namespace {
// 内存池和读取上限
const size_t ARENA_CHUNK_BYTES = 65536;
const size_t ARENA_MAX_BYTES = 8388608;
const size_t CRONTAB_LIMIT = 65536;
const size_t COMM_LIMIT = 64;
const size_t PATH_BYTES = 128;
const size_t TIME_BYTES = 40;

// 结果数量与设备文本字节上限
const size_t MAX_USER_BYTES = 32;
const size_t MAX_USERS = 64;
const size_t MAX_JOBS = 200;
const size_t MAX_COMMAND_BYTES = 1024;
const size_t MAX_TEXT_BYTES = 120000;

const char* const CRONTAB_DIRECTORY = "/etc/crontabs";
const char* const PROC_DIRECTORY = "/proc";
const char* const DAEMON_NAME = "crond";
const char* const ARGUMENT_NAMES[] = { "user" };
const char* const SPECIAL_NOTE = "@ schedules need FEATURE_CROND_SPECIAL_TIMES, which default OpenWrt builds do not enable";
const char* const IGNORED_NOTE = "crond ignores this file: the user is unknown or the file is not owned by root";

// 一个计划任务
struct Job {
    const char* user;
    // crond 是否会加载这个任务所在的文件
    bool isLoaded;
    Platform::CronEntry entry;
};

// 常量文本视图
Base::TextView Text(const char* value)
{
    return Base::TextView::FromCString(value);
}

// 用户名只允许字母、数字、下划线和减号；crond 跳过带点号的文件
bool IsValidUser(Base::TextView name)
{
    if (name.length == 0 || name.length > MAX_USER_BYTES) {
        return false;
    }
    for (size_t index = 0; index < name.length; ++index) {
        const char value = name.data[index];
        const bool allowed = (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z')
            || (value >= '0' && value <= '9') || value == '_' || value == '-';
        if (!allowed) {
            return false;
        }
    }
    return true;
}

// 列出任务表目录里的用户名，按名字升序
Base::Status ListUsers(Base::Arena& arena, Base::TextView onlyUser, Base::Array<const char*>& users)
{
    DIR* directory = opendir(CRONTAB_DIRECTORY);
    if (directory == nullptr) {
        return Base::Status::Ok();
    }
    Base::Status status = Base::Status::Ok();
    for (const dirent* entry = readdir(directory); entry != nullptr && status.IsOk(); entry = readdir(directory)) {
        const Base::TextView name = Text(entry->d_name);
        if (!IsValidUser(name) || (onlyUser.data != nullptr && !name.Equals(onlyUser))) {
            continue;
        }
        const char* copied = CopyCString(arena, name);
        if (copied == nullptr) {
            status = Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of request memory");
            break;
        }
        status = users.Push(copied);
        // 插入排序，保持升序
        for (size_t index = users.Count(); status.IsOk() && index > 1; --index) {
            if (strcmp(users.At(index - 2), users.At(index - 1)) <= 0) {
                break;
            }
            const char* swapped = users.At(index - 2);
            users.At(index - 2) = users.At(index - 1);
            users.At(index - 1) = swapped;
        }
    }
    closedir(directory);
    return status;
}

// 读取并解析一个用户的任务表，追加到 jobs；读不到时不追加，超长时 cut 置为 true
Base::Status LoadTable(Base::Arena& arena, const char* user, Base::Array<Job>& jobs, bool& cut)
{
    char path[PATH_BYTES];
    const int written = snprintf(path, sizeof(path), "%s/%s", CRONTAB_DIRECTORY, user);
    if (written < 0 || static_cast<size_t>(written) >= sizeof(path)) {
        return Base::Status::Ok();
    }
    struct stat information = {};
    const bool isRootOwned = stat(path, &information) == 0 && information.st_uid == 0;
    const bool isLoaded = isRootOwned && getpwnam(user) != nullptr;
    Base::TextBuffer content(arena, CRONTAB_LIMIT);
    const Base::Status readStatus = System::ReadFile(path, content);
    if (!readStatus.IsOk() && readStatus.code != Base::StatusCode::TOO_LARGE) {
        return Base::Status::Ok();
    }
    cut = cut || content.IsTruncated();
    Base::Array<Platform::CronEntry> entries(arena);
    Base::Status status = Platform::ParseCrontab(arena, content.View(), entries);
    for (size_t index = 0; status.IsOk() && index < entries.Count(); ++index) {
        const Job job = { user, isLoaded, entries.At(index) };
        status = jobs.Push(job);
    }
    return status;
}

// 在 /proc 里查找 crond 进程；无法读取时返回 false
bool FindDaemon(bool& isRunning)
{
    DIR* directory = opendir(PROC_DIRECTORY);
    if (directory == nullptr) {
        return false;
    }
    isRunning = false;
    for (const dirent* entry = readdir(directory); entry != nullptr && !isRunning; entry = readdir(directory)) {
        if (entry->d_name[0] < '0' || entry->d_name[0] > '9') {
            continue;
        }
        char path[PATH_BYTES];
        const int written = snprintf(path, sizeof(path), "%s/%.20s/comm", PROC_DIRECTORY, entry->d_name);
        if (written < 0 || static_cast<size_t>(written) >= sizeof(path)) {
            continue;
        }
        Base::Arena arena(COMM_LIMIT * 2, COMM_LIMIT * 8);
        Base::TextBuffer content(arena, COMM_LIMIT);
        isRunning = System::ReadFile(path, content).IsOk() && content.View().Trim().Equals(Text(DAEMON_NAME));
    }
    closedir(directory);
    return true;
}

// 按 gmtime 或本地时间写入时刻
void WriteTime(Json::JsonWriter& writer, const char* key, int64_t seconds, bool isUtc)
{
    const time_t moment = static_cast<time_t>(seconds);
    struct tm parts = {};
    if ((isUtc ? gmtime_r(&moment, &parts) : localtime_r(&moment, &parts)) == nullptr) {
        return;
    }
    char text[TIME_BYTES];
    const size_t length = strftime(text, sizeof(text), isUtc ? "%Y-%m-%dT%H:%M:%SZ" : "%Y-%m-%dT%H:%M:%S%z", &parts);
    if (length == 0) {
        return;
    }
    writer.Key(key);
    writer.Text(Text(text));
}

// 写一个任务
void WriteJob(Json::JsonWriter& writer, Base::Arena& arena, const Job& job, int64_t now, size_t& textBytes)
{
    const Platform::CronEntry& entry = job.entry;
    Base::TextView schedule = Text("");
    if (!Policy::RedactText(arena, entry.schedule, schedule).IsOk()) {
        schedule = Text(Policy::REDACTED_TEXT);
    }
    Base::TextView command = Text("");
    if (!Platform::RedactCronCommand(arena, entry.command, MAX_COMMAND_BYTES, command).IsOk()) {
        command = Text(Policy::REDACTED_TEXT);
    }
    const Base::TextView user = Text(job.user);
    writer.BeginObject();
    writer.Key("user");
    writer.Text(user);
    writer.Key("schedule");
    writer.Text(schedule);
    writer.Key("command");
    writer.Text(command);
    textBytes += user.length + schedule.length + command.length;
    int64_t next = 0;
    const bool hasNext = job.isLoaded && !entry.isReboot && Platform::NextRun(entry.when, now, next);
    if (entry.isReboot) {
        writer.Key("atReboot");
        writer.Bool(true);
    }
    // @ 别名在默认编译的 crond 里不执行，时间单独命名，避免误以为一定会执行
    if (hasNext) {
        WriteTime(writer, entry.isSpecial ? "nextRunIfSupportedUtc" : "nextRunUtc", next, true);
        WriteTime(writer, entry.isSpecial ? "nextRunIfSupportedLocal" : "nextRunLocal", next, false);
    }
    if (entry.isSpecial) {
        writer.Key("note");
        writer.Text(Text(SPECIAL_NOTE));
    }
    if (!job.isLoaded) {
        writer.Key("ignored");
        writer.Text(Text(IGNORED_NOTE));
    }
    writer.EndObject();
}

// 工具处理函数
Base::Status HandleCronList(ToolContext& context, const Json::JsonValue& arguments, Json::JsonWriter& result)
{
    ToolArguments reader(context.arena, arguments);
    Base::Status status = reader.AllowOnly(ARGUMENT_NAMES, 1);
    if (!status.IsOk()) {
        return status;
    }
    Base::TextView user = { nullptr, 0 };
    status = reader.ReadText("user", MAX_USER_BYTES, user);
    if (!status.IsOk()) {
        return status;
    }
    if (user.data != nullptr && !IsValidUser(user)) {
        return Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, "user: invalid name");
    }

    Base::Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    Base::Array<const char*> users(arena);
    status = ListUsers(arena, user, users);
    if (!status.IsOk()) {
        return status;
    }

    Base::Array<Job> jobs(arena);
    bool cut = users.Count() > MAX_USERS;
    for (size_t index = 0; index < users.Count() && index < MAX_USERS; ++index) {
        status = LoadTable(arena, users.At(index), jobs, cut);
        if (!status.IsOk()) {
            return status;
        }
    }

    bool isRunning = false;
    const bool hasRunState = FindDaemon(isRunning);
    const int64_t now = static_cast<int64_t>(time(nullptr));

    result.BeginObject();
    if (hasRunState) {
        result.Key("crondRunning");
        result.Bool(isRunning);
    }
    result.Key("jobs");
    result.BeginArray();
    size_t textBytes = 0;
    size_t writtenJobs = 0;
    while (writtenJobs < jobs.Count() && writtenJobs < MAX_JOBS && textBytes < MAX_TEXT_BYTES) {
        WriteJob(result, arena, jobs.At(writtenJobs), now, textBytes);
        ++writtenJobs;
    }
    result.EndArray();
    result.Key("totalJobs");
    result.Uint64(jobs.Count());
    result.Key("truncated");
    result.Bool(cut || writtenJobs < jobs.Count());
    WriteDataNotice(result);
    result.EndObject();
    return Base::Status::Ok();
}
}

extern const ToolSpec SPEC;
const ToolSpec SPEC = {
    "cron_list",
    "Scheduled tasks",
    "List scheduled tasks from /etc/crontabs with their next run time in UTC and device local time, and whether crond is running. Secrets in commands are masked.",
    "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{\"user\":{\"type\":\"string\",\"description\":\"Only list this user's crontab, such as root.\"}}}",
    RiskLevel::READ_ONLY,
    nullptr,
    &HandleCronList,
};

}
