# 插件目录生成：把 Plugins 目录的 JSON 描述文件生成为 PluginCatalog.cpp。
# SPDX-License-Identifier: GPL-3.0-only
# 函数内不使用 file(GLOB)，必须能在 cmake -P 脚本模式下运行。
cmake_policy(VERSION 3.20)

function(GeneratePluginCatalog outputFile)
    # 1) 按文件名升序排列描述文件
    set(pluginDocuments ${ARGN})
    list(SORT pluginDocuments)

    # 2) 逐个读取文件并检查不允许的文本与长度
    set(pluginEntries "")
    set(pluginDocumentCount 0)
    foreach(pluginDocument ${pluginDocuments})
        file(READ "${pluginDocument}" documentContent)
        string(FIND "${documentContent}" ")PLUGIN\"" forbiddenPosition)
        if(NOT forbiddenPosition EQUAL -1)
            message(FATAL_ERROR "插件描述文件含有不允许的文本：${pluginDocument}")
        endif()
        string(LENGTH "${documentContent}" documentLength)
        if(documentLength GREATER 15000)
            message(FATAL_ERROR "插件描述文件太长：${pluginDocument}")
        endif()
        string(APPEND pluginEntries "    R\"PLUGIN(${documentContent})PLUGIN\",\n")
        math(EXPR pluginDocumentCount "${pluginDocumentCount} + 1")
    endforeach()

    # 3) 没有描述文件时数组内容为 nullptr，个数为 0
    if(pluginDocumentCount EQUAL 0)
        set(pluginEntries "    nullptr,\n")
    endif()

    # 4) 用 file(CONFIGURE ... @ONLY) 写出，内容不变时不更新时间
    file(CONFIGURE OUTPUT "${outputFile}" CONTENT "#include \"Platform/PluginCatalog.h\"

namespace Platform {
const char* const PLUGIN_DOCUMENTS[] = {
@pluginEntries@};
const size_t PLUGIN_DOCUMENT_COUNT = @pluginDocumentCount@;
}
" @ONLY)
endfunction()
