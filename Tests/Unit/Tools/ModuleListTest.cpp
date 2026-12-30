// module_list 工具的单元测试：参数校验、模块列表排序过滤、参数脱敏与缺失处理。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonValue.h"
#include "Json/JsonWriter.h"
#include "System/Clock.h"
#include "Tools/Tool.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace Tools::ModuleList {
extern const ToolSpec SPEC;
Base::Status ListModules(
    ToolContext& context,
    const Json::JsonValue& arguments,
    const char* modulesFile,
    const char* sysModuleDirectory,
    Json::JsonWriter& result);
}

using Base::Arena;
using Base::Status;
using Base::StatusCode;
using Base::TextBuffer;
using Base::TextView;
using Json::JsonDocument;
using Json::JsonType;
using Json::JsonValue;
using Json::JsonWriter;
using System::MonotonicMs;
using Tools::RiskLevel;
using Tools::ToolContext;
using Tools::ToolSpec;

namespace {
const size_t DEFAULT_CHUNK_BYTES = 4096;
const size_t DEFAULT_MAX_BYTES = 1048576;
const size_t OUTPUT_LIMIT = 262144;
const int64_t TEST_TIMEOUT_MS = 10000;
const size_t PATH_LIMIT = 512;

TextView View(const char* text)
{
    return TextView::FromCString(text);
}

bool WriteTextFile(const char* path, const char* content)
{
    FILE* file = fopen(path, "wb");
    if (file == nullptr) {
        return false;
    }
    const size_t length = strlen(content);
    const size_t written = fwrite(content, 1, length, file);
    fclose(file);
    return written == length;
}

Status CallWithPaths(
    Arena& arena,
    TextBuffer& output,
    JsonDocument& argumentDocument,
    const char* argumentsJson,
    const char* modulesFile,
    const char* sysModuleDirectory)
{
    CHECK(argumentDocument.Parse(View(argumentsJson)).IsOk());
    ToolContext context = {arena, View("test-client"), MonotonicMs() + TEST_TIMEOUT_MS};
    JsonWriter writer(output);
    return Tools::ModuleList::ListModules(
        context,
        argumentDocument.Root(),
        modulesFile,
        sysModuleDirectory,
        writer);
}

const ToolSpec* FindToolInCatalog(const char* name)
{
    for (size_t i = 0; i < Tools::TOOL_COUNT; ++i) {
        if (strcmp(Tools::TOOL_CATALOG[i]->name, name) == 0) {
            return Tools::TOOL_CATALOG[i];
        }
    }
    return nullptr;
}
}

TEST_CASE(ModuleListCatalogAndSchema)
{
    const ToolSpec* spec = FindToolInCatalog("module_list");
    CHECK(spec != nullptr);
    if (spec == nullptr) {
        return;
    }
    CHECK(spec->risk == RiskLevel::READ_ONLY);

    JsonDocument schemaDoc;
    CHECK(schemaDoc.Parse(View(spec->inputSchema)).IsOk());
    CHECK(schemaDoc.Root().Type() == JsonType::OBJECT);
}

TEST_CASE(ModuleListRejectsInvalidArguments)
{
    const char* invalidInputs[] = {
        "{\"x\":1}",
        "{\"limit\":0}",
        "{\"limit\":501}",
        "{\"limit\":\"10\"}",
        "{\"includeParameters\":\"yes\"}",
        "{\"nameFilter\":123}"
    };

    for (size_t i = 0; i < sizeof(invalidInputs) / sizeof(invalidInputs[0]); ++i) {
        Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        const Status status = CallWithPaths(
            arena,
            output,
            argDoc,
            invalidInputs[i],
            "/tmp/nonexistent-modules",
            "/tmp/nonexistent-sys-module");
        CHECK(status.code == StatusCode::INVALID_ARGUMENT);
    }
}

TEST_CASE(ModuleListMissingProcModulesReturnsUnavailable)
{
    Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
    TextBuffer output(arena, OUTPUT_LIMIT);
    JsonDocument argDoc;
    const Status status = CallWithPaths(
        arena,
        output,
        argDoc,
        "{}",
        "/tmp/openwrt-mcp-missing-modules-file",
        "/tmp/openwrt-mcp-missing-sys-module");
    CHECK(status.code == StatusCode::UNAVAILABLE);
    CHECK_TEXT("kernel modules are not supported", status.message);
}

TEST_CASE(ModuleListSortsFiltersRedactsAndTruncates)
{
    char tempDir[] = "/tmp/openwrt-mcp-modlist-XXXXXX";
    CHECK(mkdtemp(tempDir) != nullptr);

    char modulesPath[PATH_LIMIT];
    const int modWritten = snprintf(modulesPath, sizeof(modulesPath), "%s/modules", tempDir);
    CHECK(modWritten > 0 && static_cast<size_t>(modWritten) < sizeof(modulesPath));

    const char* modulesContent =
        "z_mod 2048 2 a,b, Live 0xffffffffc0000000\n"
        "bad_line_only_two\n"
        "a_mod 1024 0 - Live 0xffffffffc0001000\n"
        "m_mod 4096 1 z_mod, Loading 0xffffffffc0002000\n";
    CHECK(WriteTextFile(modulesPath, modulesContent));

    char sysDir[PATH_LIMIT];
    const int sysWritten = snprintf(sysDir, sizeof(sysDir), "%s/sys_module", tempDir);
    CHECK(sysWritten > 0 && static_cast<size_t>(sysWritten) < sizeof(sysDir));
    CHECK(mkdir(sysDir, 0755) == 0);

    char aModDir[PATH_LIMIT];
    const int aDirWritten = snprintf(aModDir, sizeof(aModDir), "%s/a_mod", sysDir);
    CHECK(aDirWritten > 0 && static_cast<size_t>(aDirWritten) < sizeof(aModDir));
    CHECK(mkdir(aModDir, 0755) == 0);

    char aParamsDir[PATH_LIMIT];
    const int aParamsWritten = snprintf(aParamsDir, sizeof(aParamsDir), "%s/parameters", aModDir);
    CHECK(aParamsWritten > 0 && static_cast<size_t>(aParamsWritten) < sizeof(aParamsDir));
    CHECK(mkdir(aParamsDir, 0755) == 0);

    char versionPath[PATH_LIMIT];
    const int verWritten = snprintf(versionPath, sizeof(versionPath), "%s/version", aModDir);
    CHECK(verWritten > 0 && static_cast<size_t>(verWritten) < sizeof(versionPath));
    CHECK(WriteTextFile(versionPath, "1.2.3\n"));

    char passwordPath[PATH_LIMIT];
    const int passWritten = snprintf(passwordPath, sizeof(passwordPath), "%s/password", aParamsDir);
    CHECK(passWritten > 0 && static_cast<size_t>(passWritten) < sizeof(passwordPath));
    CHECK(WriteTextFile(passwordPath, "supersecret\n"));

    // 1. 全量读取 + includeParameters: 按名字升序，地址不出现，password 被遮蔽
    {
        Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        const Status status = CallWithPaths(
            arena,
            output,
            argDoc,
            "{\"includeParameters\":true}",
            modulesPath,
            sysDir);
        CHECK(status.IsOk());

        JsonDocument outDoc;
        CHECK(outDoc.Parse(output.View()).IsOk());
        const JsonValue root = outDoc.Root();
        CHECK(root.Type() == JsonType::OBJECT);

        JsonValue notice;
        CHECK(root.FindMember("notice", notice));

        JsonValue totalCount;
        CHECK(root.FindMember("totalCount", totalCount));
        int64_t totalVal = 0;
        CHECK(totalCount.GetInt64(totalVal));
        CHECK_INT(3, totalVal);

        JsonValue truncated;
        CHECK(root.FindMember("truncated", truncated));
        bool truncVal = true;
        CHECK(truncated.GetBool(truncVal));
        CHECK(!truncVal);

        JsonValue modules;
        CHECK(root.FindMember("modules", modules));
        CHECK_UINT(3, modules.ItemCount());

        JsonValue first;
        CHECK(modules.ItemAt(0, first));
        JsonValue firstName;
        CHECK(first.FindMember("name", firstName));
        TextView firstNameText = View("");
        CHECK(firstName.GetText(firstNameText));
        CHECK(firstNameText.Equals(View("a_mod")));

        JsonValue firstUsedBy;
        CHECK(first.FindMember("usedBy", firstUsedBy));
        CHECK_UINT(0, firstUsedBy.ItemCount());

        JsonValue firstVersion;
        CHECK(first.FindMember("version", firstVersion));
        TextView verText = View("");
        CHECK(firstVersion.GetText(verText));
        CHECK(verText.Equals(View("1.2.3")));

        JsonValue firstParams;
        CHECK(first.FindMember("parameters", firstParams));
        JsonValue passVal;
        CHECK(firstParams.FindMember("password", passVal));
        TextView passText = View("");
        CHECK(passVal.GetText(passText));
        CHECK(!passText.Equals(View("supersecret")));

        JsonValue third;
        CHECK(modules.ItemAt(2, third));
        JsonValue thirdName;
        CHECK(third.FindMember("name", thirdName));
        TextView thirdNameText = View("");
        CHECK(thirdName.GetText(thirdNameText));
        CHECK(thirdNameText.Equals(View("z_mod")));

        JsonValue thirdUsedBy;
        CHECK(third.FindMember("usedBy", thirdUsedBy));
        CHECK_UINT(2, thirdUsedBy.ItemCount());
    }

    // 2. limit 为 1 时 truncated 为 true
    {
        Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        const Status status = CallWithPaths(
            arena,
            output,
            argDoc,
            "{\"limit\":1}",
            modulesPath,
            sysDir);
        CHECK(status.IsOk());

        JsonDocument outDoc;
        CHECK(outDoc.Parse(output.View()).IsOk());
        JsonValue root = outDoc.Root();

        JsonValue truncated;
        CHECK(root.FindMember("truncated", truncated));
        bool truncVal = false;
        CHECK(truncated.GetBool(truncVal));
        CHECK(truncVal);

        JsonValue modules;
        CHECK(root.FindMember("modules", modules));
        CHECK_UINT(1, modules.ItemCount());
    }

    // 3. nameFilter 过滤
    {
        Arena arena(DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BYTES);
        TextBuffer output(arena, OUTPUT_LIMIT);
        JsonDocument argDoc;
        const Status status = CallWithPaths(
            arena,
            output,
            argDoc,
            "{\"nameFilter\":\"m_mod\"}",
            modulesPath,
            sysDir);
        CHECK(status.IsOk());

        JsonDocument outDoc;
        CHECK(outDoc.Parse(output.View()).IsOk());
        JsonValue modules;
        CHECK(outDoc.Root().FindMember("modules", modules));
        CHECK_UINT(1, modules.ItemCount());
    }

    unlink(passwordPath);
    unlink(versionPath);
    rmdir(aParamsDir);
    rmdir(aModDir);
    rmdir(sysDir);
    unlink(modulesPath);
    rmdir(tempDir);
}
