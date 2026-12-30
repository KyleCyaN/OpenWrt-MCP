// LXC 容器列表解析：把 ubus lxc list 返回的 JSON 解析为容器数组。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"

namespace Platform {

// 一个 LXC 容器；state 为小写
struct LxcContainer {
    Base::TextView name;
    Base::TextView state;
};

// 解析 ubus "lxc list" 的回复 {"名字":"STOPPED",…}；值不是文本的成员跳过，按名字升序
[[nodiscard]] Base::Status ParseLxcList(Base::Arena& arena, Base::TextView replyJson, Base::Array<LxcContainer>& containers);

}
