// 设备端工具清单导出程序：把 Tools::TOOL_CATALOG 导出为 JSON 数组，或校验既有清单是否最新。
// SPDX-License-Identifier: GPL-3.0-only

#include "Base/Arena.h"
#include "Base/Status.h"
#include "Base/TextBuffer.h"
#include "Base/TextView.h"
#include "Json/JsonWriter.h"
#include "Protocol/ToolSpecWriter.h"
#include "Tools/Tool.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

// 打印命令行用法
void PrintUsage()
{
    fprintf(stderr, "Usage: ExportCatalog [--check <path>]\n");
}

// 把单个工具序列化为一行 JSON，失败返回 false
bool FormatToolLine(const Tools::ToolSpec& tool, Base::TextBuffer& lineBuffer)
{
    Json::JsonWriter writer(lineBuffer);
    Protocol::WriteToolSpec(writer, tool);
    if (!writer.Finish().IsOk()) {
        return false;
    }
    return true;
}

// 从文件读取全部字节到新分配的缓冲区；失败返回 nullptr
char* ReadAllBytes(const char* filePath, size_t& outLength)
{
    FILE* file = fopen(filePath, "rb");
    if (file == nullptr) {
        return nullptr;
    }

    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        return nullptr;
    }
    const long rawSize = ftell(file);
    if (rawSize < 0) {
        fclose(file);
        return nullptr;
    }
    if (fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        return nullptr;
    }

    const size_t totalBytes = static_cast<size_t>(rawSize);
    char* data = static_cast<char*>(malloc(totalBytes > 0 ? totalBytes : 1));
    if (data == nullptr) {
        fclose(file);
        return nullptr;
    }

    if (totalBytes > 0) {
        const size_t readBytes = fread(data, 1, totalBytes, file);
        if (readBytes != totalBytes) {
            free(data);
            fclose(file);
            return nullptr;
        }
    }

    fclose(file);
    outLength = totalBytes;
    return data;
}

// 逐字节比对生成结果与目标文件内容
int CheckCatalogFile(const char* filePath)
{
    size_t fileLength = 0;
    char* fileData = ReadAllBytes(filePath, fileLength);
    if (fileData == nullptr) {
        fprintf(stderr, "cannot read the file\n");
        return 2;
    }

    size_t offset = 0;
    const char* header = "[\n";
    const size_t headerLength = 2;
    if (fileLength < headerLength || memcmp(fileData, header, headerLength) != 0) {
        free(fileData);
        fprintf(stderr, "Desktop/Catalog/DeviceTools.json is out of date. Run Scripts/UpdateDeviceTools.sh.\n");
        return 1;
    }
    offset += headerLength;

    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        Base::Arena arena(65536, 1048576);
        Base::TextBuffer lineBuffer(arena, 262144);
        if (!FormatToolLine(*Tools::TOOL_CATALOG[index], lineBuffer)) {
            free(fileData);
            return 3;
        }

        const Base::TextView view = lineBuffer.View();
        const bool hasComma = (index + 1 < Tools::TOOL_COUNT);
        const size_t suffixLength = hasComma ? 2 : 1;
        if (offset + view.length + suffixLength > fileLength) {
            free(fileData);
            fprintf(stderr, "Desktop/Catalog/DeviceTools.json is out of date. Run Scripts/UpdateDeviceTools.sh.\n");
            return 1;
        }
        if (view.length > 0 && memcmp(fileData + offset, view.data, view.length) != 0) {
            free(fileData);
            fprintf(stderr, "Desktop/Catalog/DeviceTools.json is out of date. Run Scripts/UpdateDeviceTools.sh.\n");
            return 1;
        }
        offset += view.length;
        if (hasComma) {
            if (fileData[offset] != ',' || fileData[offset + 1] != '\n') {
                free(fileData);
                fprintf(stderr, "Desktop/Catalog/DeviceTools.json is out of date. Run Scripts/UpdateDeviceTools.sh.\n");
                return 1;
            }
            offset += 2;
        } else {
            if (fileData[offset] != '\n') {
                free(fileData);
                fprintf(stderr, "Desktop/Catalog/DeviceTools.json is out of date. Run Scripts/UpdateDeviceTools.sh.\n");
                return 1;
            }
            offset += 1;
        }
    }

    const char* footer = "]\n";
    const size_t footerLength = 2;
    if (offset + footerLength != fileLength || memcmp(fileData + offset, footer, footerLength) != 0) {
        free(fileData);
        fprintf(stderr, "Desktop/Catalog/DeviceTools.json is out of date. Run Scripts/UpdateDeviceTools.sh.\n");
        return 1;
    }

    free(fileData);
    return 0;
}

// 把工具清单输出到标准输出
int WriteCatalogToStdout()
{
    if (fputs("[\n", stdout) == EOF) {
        return 3;
    }

    for (size_t index = 0; index < Tools::TOOL_COUNT; ++index) {
        Base::Arena arena(65536, 1048576);
        Base::TextBuffer lineBuffer(arena, 262144);
        if (!FormatToolLine(*Tools::TOOL_CATALOG[index], lineBuffer)) {
            return 3;
        }

        const Base::TextView view = lineBuffer.View();
        if (view.length > 0 && fwrite(view.data, 1, view.length, stdout) != view.length) {
            return 3;
        }
        if (index + 1 < Tools::TOOL_COUNT) {
            if (fputs(",\n", stdout) == EOF) {
                return 3;
            }
        } else {
            if (fputs("\n", stdout) == EOF) {
                return 3;
            }
        }
    }

    if (fputs("]\n", stdout) == EOF) {
        return 3;
    }
    return 0;
}

}

int main(int argc, char** argv)
{
    if (argc == 1) {
        return WriteCatalogToStdout();
    }
    if (argc == 3 && strcmp(argv[1], "--check") == 0) {
        return CheckCatalogFile(argv[2]);
    }
    PrintUsage();
    return 64;
}
