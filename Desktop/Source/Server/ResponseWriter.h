// MCP 应答写入器：负责构造各类 JSON-RPC 成功与错误消息。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/TextView.h"
#include "Json/JsonWriter.h"
#include "Text/JsonTree.h"

namespace Server {

// 写 JSON-RPC 错误应答；sendId 为 false 时省略 id，id 为 nullptr 时写 null
void WriteErrorResponse(Json::JsonWriter& writer, const Text::JsonNode* idNode, bool sendId, int64_t errorCode, const char* message);

// 写不支持协议版本的错误应答
void WriteUnsupportedVersionResponse(Json::JsonWriter& writer, const Text::JsonNode* idNode, bool sendId, Base::TextView requestedVersion);

// 开始写成功应答的 result 对象；新版附带 resultType 和 _meta
void BeginResult(Json::JsonWriter& writer, Base::TextView idRaw, bool isModern, const char* serverVersion);

// 结束写成功应答的 result 对象与外层对象
void EndResult(Json::JsonWriter& writer);

// 写 server/discover 应答
void WriteDiscoverResponse(Json::JsonWriter& writer, Base::TextView idRaw, bool isModern, const char* serverVersion);

// 写 initialize 应答
void WriteInitializeResponse(Json::JsonWriter& writer, Base::TextView idRaw, const char* serverVersion);

// 写 ping 应答
void WritePingResponse(Json::JsonWriter& writer, Base::TextView idRaw, bool isModern, const char* serverVersion);

// 写 tools/list 应答中的缓存字段
void WriteToolsListCacheMembers(Json::JsonWriter& writer);

// 写工具调用失败的正常 result 应答
void WriteToolFailureResponse(Json::JsonWriter& writer, Base::TextView idRaw, bool isModern, const char* serverVersion, Base::TextView routerName, Base::TextView message);

// 写转发路由器结果的正常 result 应答
void WriteRouterResultResponse(Json::JsonWriter& writer, Base::TextView idRaw, bool isModern, const char* serverVersion, Base::TextView routerName, const Text::JsonNode& result);

}
