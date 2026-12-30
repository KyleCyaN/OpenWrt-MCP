// 内置工具清单：加载设备端工具列表并改写为带 router 参数的电脑端工具定义。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Json/JsonWriter.h"
#include "Text/JsonTree.h"

#include <stddef.h>

namespace Catalog {

extern const unsigned char BUILTIN_TOOLS_DATA[];
extern const size_t BUILTIN_TOOLS_LENGTH;

// 每个工具都有的参数名
const char* const ROUTER_PARAMETER = "router";

// 解析内置清单，得到工具数组；文本指向静态数据
[[nodiscard]] Base::Status LoadBuiltinTools(Base::Arena& arena, const Text::JsonNode*& tools);

// 按名字找工具，没有返回 nullptr；tools 可以是 nullptr
const Text::JsonNode* FindToolByName(const Text::JsonNode* tools, Base::TextView toolName);

// annotations.readOnlyHint 正好是 true
bool IsReadOnlyTool(const Text::JsonNode& tool);

// 把全部工具写进 writer 当前打开的数组，每个都加上必填的 router 参数
[[nodiscard]] Base::Status WriteBuiltinTools(Base::Arena& arena, const Text::JsonNode& tools, Json::JsonWriter& writer);

// 生成去掉 router 成员后的参数对象文本；arguments 为 nullptr 或 JSON null 时得到 {}
[[nodiscard]] Base::Status RemoveRouterParameter(Base::Arena& arena, const Text::JsonNode* arguments, Base::TextView& argumentsJson);

}
