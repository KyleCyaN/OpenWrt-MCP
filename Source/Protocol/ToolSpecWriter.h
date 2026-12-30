// 工具清单序列化：把单个工具的元信息写成 tools/list 条目。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Json/JsonWriter.h"
#include "Tools/Tool.h"

namespace Protocol {

// 把一个工具写成 tools/list 里的一项
void WriteToolSpec(Json::JsonWriter& writer, const Tools::ToolSpec& tool);

}
