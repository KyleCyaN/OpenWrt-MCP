# 工具目录生成：根据工具源文件列表生成 ToolCatalog.cpp。
# SPDX-License-Identifier: GPL-3.0-only
# 函数内不使用 file(GLOB)，必须能在 cmake -P 脚本模式下运行。
cmake_policy(VERSION 3.20)

function(GenerateToolCatalog outputFile toolHeader)
    # 1) 工具头文件不存在时，只生成一行注释
    if(NOT EXISTS "${toolHeader}")
        file(CONFIGURE OUTPUT "${outputFile}" CONTENT "// 本文件由构建脚本自动生成，请勿手工编辑。\n" @ONLY)
        return()
    endif()

    # 2) 由文件名推导 snake_case 工具名，并检查重复
    set(toolNames "")
    set(catalogDeclarations "")
    set(catalogPointers "")
    set(toolEntryCount 0)
    foreach(toolSource ${ARGN})
        get_filename_component(toolFileName "${toolSource}" NAME)
        string(REGEX REPLACE "\\.[^.]*$" "" toolName "${toolFileName}")
        string(REGEX REPLACE "([a-z0-9])([A-Z])" "\\1_\\2" snakeName "${toolName}")
        string(TOLOWER "${snakeName}" snakeName)
        if("${snakeName}" IN_LIST toolNames)
            message(FATAL_ERROR "工具名重复：${snakeName}")
        endif()
        list(APPEND toolNames "${snakeName}")
        # 记录 snakeName 与对应类型名，下标从 0 开始
        set(entryKey${toolEntryCount} "${snakeName}")
        set(entryName${toolEntryCount} "${toolName}")
        math(EXPR toolEntryCount "${toolEntryCount} + 1")
    endforeach()

    # 3) 按 snake_case 工具名升序排列
    if(toolEntryCount GREATER 0)
        list(SORT toolNames)
        set(catalogCount 0)
        foreach(sortedSnakeName ${toolNames})
            foreach(index RANGE 0 ${toolEntryCount})
                if(index EQUAL toolEntryCount)
                    break()
                endif()
                if(entryKey${index} STREQUAL sortedSnakeName)
                    set(sortedTypeName "${entryName${index}}")
                    break()
                endif()
            endforeach()
            string(APPEND catalogDeclarations
                "namespace Tools::${sortedTypeName} { extern const ToolSpec SPEC; }\n")
            string(APPEND catalogPointers "    &${sortedTypeName}::SPEC,\n")
            math(EXPR catalogCount "${catalogCount} + 1")
        endforeach()
        set(catalogCountText "${catalogCount}")
    else()
        # 没有工具时数组内容为 { nullptr }，TOOL_COUNT 为 0
        set(catalogDeclarations "")
        set(catalogPointers "    nullptr,\n")
        set(catalogCountText "0")
    endif()

    # 4) 用 file(CONFIGURE ... @ONLY) 写出，内容不变时不更新时间
    file(CONFIGURE OUTPUT "${outputFile}" CONTENT
"#include \"Tools/Tool.h\"
@catalogDeclarations@namespace Tools {
const ToolSpec* const TOOL_CATALOG[] = {
@catalogPointers@};
const size_t TOOL_COUNT = @catalogCountText@;
}
" @ONLY)
endfunction()
