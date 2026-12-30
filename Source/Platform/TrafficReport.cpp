// 流量统计解析实现。输出格式依据 nlbwmon 源码 client.c 的 handle_json 和 handle_list。
// SPDX-License-Identifier: GPL-3.0-only

#include "Platform/TrafficReport.h"

#include "Json/JsonValue.h"

#include <stddef.h>
#include <stdlib.h>
#include <string.h>

namespace Platform {

namespace {
const char* const BAD_OUTPUT_MESSAGE = "unexpected nlbw output";
const char* const OUT_OF_MEMORY_MESSAGE = "out of request memory";

// nlbw 最多输出的列数
const size_t MAX_COLUMNS = 16;

// 日期 YYYY-MM-DD 的长度
const size_t DATE_LENGTH = 10;

// 计数列与行里对应成员的关系
struct CounterColumn { const char* name; uint64_t TrafficRow::*member; };

const CounterColumn COUNTER_COLUMNS[] = {
    {"conns", &TrafficRow::connections},
    {"rx_bytes", &TrafficRow::downloadBytes},
    {"rx_pkts", &TrafficRow::downloadPackets},
    {"tx_bytes", &TrafficRow::uploadBytes},
    {"tx_pkts", &TrafficRow::uploadPackets},
};

// 文本列与行里对应成员的关系
struct TextColumn { const char* name; Base::TextView TrafficRow::*member; };

const TextColumn TEXT_COLUMNS[] = {
    {"ip", &TrafficRow::ip},
    {"mac", &TrafficRow::mac},
    {"proto", &TrafficRow::protocol},
    {"layer7", &TrafficRow::application},
};

const size_t COUNTER_COUNT = sizeof(COUNTER_COLUMNS) / sizeof(COUNTER_COLUMNS[0]);

Base::TextView View(const char* text)
{
    return Base::TextView::FromCString(text);
}

// 复制文本到 arena；空文本得到空视图，内存不足返回 false
bool Copy(Base::Arena& arena, Base::TextView text, Base::TextView& copied)
{
    copied = View("");
    if (text.length == 0) {
        return true;
    }
    char* target = static_cast<char*>(arena.Allocate(text.length, 1));
    if (target == nullptr) {
        return false;
    }
    memcpy(target, text.data, text.length);
    copied.data = target;
    copied.length = text.length;
    return true;
}

// 读取一行；行不完整时 isComplete 为 false。内存不足返回 false
bool ReadRow(Base::Arena& arena, const Base::TextView* columns, size_t columnCount, const Json::JsonValue& values,
    TrafficRow& row, bool& isComplete)
{
    isComplete = false;
    if (values.ItemCount() != columnCount) {
        return true;
    }
    size_t counters = 0;
    for (size_t column = 0; column < columnCount; ++column) {
        Json::JsonValue item;
        if (!values.ItemAt(column, item)) {
            return true;
        }
        for (size_t index = 0; index < COUNTER_COUNT; ++index) {
            int64_t number = 0;
            if (columns[column].Equals(View(COUNTER_COLUMNS[index].name)) && item.GetInt64(number) && number >= 0) {
                row.*(COUNTER_COLUMNS[index].member) = static_cast<uint64_t>(number);
                ++counters;
            }
        }
        for (size_t index = 0; index < sizeof(TEXT_COLUMNS) / sizeof(TEXT_COLUMNS[0]); ++index) {
            Base::TextView text;
            if (columns[column].Equals(View(TEXT_COLUMNS[index].name)) && item.GetText(text)
                && !Copy(arena, text, row.*(TEXT_COLUMNS[index].member))) {
                return false;
            }
        }
        int64_t port = 0;
        if (columns[column].Equals(View("port")) && item.GetInt64(port) && port >= 0) {
            row.hasPort = true;
            row.port = static_cast<uint64_t>(port);
        }
    }
    isComplete = counters == COUNTER_COUNT;
    return true;
}

// 两个计数之和，溢出时取最大值
uint64_t TotalBytes(const TrafficRow& row)
{
    if (row.downloadBytes > UINT64_MAX - row.uploadBytes) {
        return UINT64_MAX;
    }
    return row.downloadBytes + row.uploadBytes;
}

int CompareRows(const void* left, const void* right)
{
    const uint64_t leftTotal = TotalBytes(*static_cast<const TrafficRow*>(left));
    const uint64_t rightTotal = TotalBytes(*static_cast<const TrafficRow*>(right));
    if (leftTotal == rightTotal) {
        return 0;
    }
    return leftTotal > rightTotal ? -1 : 1;
}

bool IsDate(Base::TextView text)
{
    if (text.length != DATE_LENGTH) {
        return false;
    }
    for (size_t index = 0; index < DATE_LENGTH; ++index) {
        const char value = text.data[index];
        const bool isSeparator = index == 4 || index == 7;
        if (isSeparator ? value != '-' : (value < '0' || value > '9')) {
            return false;
        }
    }
    return true;
}
}

Base::Status ParseTrafficJson(Base::Arena& arena, Base::TextView text, Base::Array<TrafficRow>& rows)
{
    const Base::Status badOutput = Base::Status::Fail(Base::StatusCode::INVALID_ARGUMENT, BAD_OUTPUT_MESSAGE);
    Json::JsonDocument document;
    if (!document.Parse(text.Trim()).IsOk()) {
        return badOutput;
    }
    Json::JsonValue columnArray;
    Json::JsonValue dataArray;
    if (!document.Root().FindMember("columns", columnArray) || !document.Root().FindMember("data", dataArray)
        || columnArray.Type() != Json::JsonType::ARRAY || dataArray.Type() != Json::JsonType::ARRAY) {
        return badOutput;
    }
    const size_t columnCount = columnArray.ItemCount();
    if (columnCount == 0 || columnCount > MAX_COLUMNS) {
        return badOutput;
    }
    Base::TextView columns[MAX_COLUMNS] = {};
    for (size_t index = 0; index < columnCount; ++index) {
        Json::JsonValue name;
        if (!columnArray.ItemAt(index, name) || !name.GetText(columns[index])) {
            return badOutput;
        }
    }
    for (size_t index = 0; index < dataArray.ItemCount(); ++index) {
        Json::JsonValue values;
        if (!dataArray.ItemAt(index, values)) {
            continue;
        }
        TrafficRow row = {};
        row.ip = View("");
        row.mac = View("");
        row.protocol = View("");
        row.application = View("");
        bool isComplete = false;
        if (!ReadRow(arena, columns, columnCount, values, row, isComplete)) {
            return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, OUT_OF_MEMORY_MESSAGE);
        }
        if (!isComplete) {
            continue;
        }
        const Base::Status status = rows.Push(row);
        if (!status.IsOk()) {
            return status;
        }
    }
    return Base::Status::Ok();
}

void SortTrafficRows(Base::Array<TrafficRow>& rows)
{
    // 数组元素连续存放，可以直接交给 qsort
    if (rows.Count() > 1) {
        qsort(&rows.At(0), rows.Count(), sizeof(TrafficRow), &CompareRows);
    }
}

Base::TextView ParsePeriodStart(Base::TextView listOutput)
{
    size_t newline = 0;
    const bool found = listOutput.Find(View("\n"), newline);
    const Base::TextView line = listOutput.Slice(0, found ? newline : listOutput.length).Trim();
    return IsDate(line) ? line : View("");
}

}
