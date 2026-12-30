// 系统报告：把 board、info 与 openwrt_release 的内容整理成一个 JSON 对象。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Status.h"
#include "Base/TextView.h"

namespace Json {
class JsonWriter;
}

namespace System {

// 写系统报告需要的输入；文本为空或不是合法 JSON 时当作没有这份数据
struct SystemReportInputs {
    // /etc/board.json 的内容
    Base::TextView boardJson;
    // ubus system info 的回复文本
    Base::TextView infoJson;
    // /etc/openwrt_release 的内容
    Base::TextView openwrtRelease;
    // 包管理器名称，取不到时为 nullptr
    const char* packageManager;
};

// 把系统信息写成一个 JSON 对象，取不到的字段省略
[[nodiscard]] Base::Status WriteSystemReport(const SystemReportInputs& inputs, Json::JsonWriter& writer);

// 在 openwrt_release 文本里按行查找 名字='值'，去掉一对引号后返回值的视图；
// 名字必须整行匹配，找不到返回 {nullptr, 0}
Base::TextView FindReleaseValue(Base::TextView openwrtRelease, const char* name);

// 按 apk、opkg 的顺序检查常见路径，返回 "apk"、"opkg" 或 "none"
const char* DetectPackageManager();

}
