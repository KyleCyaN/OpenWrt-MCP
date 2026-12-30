// 工具清单序列化实现：按 MCP tools/list 格式输出单个工具的元信息与注解。
// SPDX-License-Identifier: GPL-3.0-only

#include "Protocol/ToolSpecWriter.h"

#include "Base/TextView.h"

namespace Protocol {

// 把一个工具写成 tools/list 里的一项
void WriteToolSpec(Json::JsonWriter& writer, const Tools::ToolSpec& tool)
{
    writer.BeginObject();
    writer.Key("name");
    writer.Text(Base::TextView::FromCString(tool.name));
    writer.Key("title");
    writer.Text(Base::TextView::FromCString(tool.title));
    writer.Key("description");
    writer.Text(Base::TextView::FromCString(tool.description));
    writer.Key("inputSchema");
    writer.Raw(Base::TextView::FromCString(tool.inputSchema));
    writer.Key("annotations");
    writer.BeginObject();
    writer.Key("readOnlyHint");
    writer.Bool(tool.risk == Tools::RiskLevel::READ_ONLY);
    writer.Key("destructiveHint");
    writer.Bool(tool.risk == Tools::RiskLevel::NEEDS_GRANT || tool.risk == Tools::RiskLevel::DANGEROUS);
    writer.EndObject();
    writer.EndObject();
}

}
