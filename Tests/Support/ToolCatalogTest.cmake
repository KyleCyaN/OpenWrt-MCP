# 工具目录生成器测试：由 ctest 以 cmake -P 方式运行。
# SPDX-License-Identifier: GPL-3.0-only
# 参数：-DprojectDir=<仓库根> -DworkDir=<临时工作目录>

if("${projectDir}" STREQUAL "" OR "${workDir}" STREQUAL "")
    message(FATAL_ERROR "缺少参数：projectDir 或 workDir")
endif()

include(${projectDir}/Cmake/ToolCatalog.cmake)

file(MAKE_DIRECTORY ${workDir})

# 1) toolHeader 不存在：生成文件不含 #include
set(outputMissing ${workDir}/CatalogMissingHeader.cpp)
GenerateToolCatalog(${outputMissing} ${workDir}/NoSuchTool.h)
file(READ ${outputMissing} missingContent)
if(missingContent MATCHES "#include")
    message(FATAL_ERROR "toolHeader 不存在时生成文件不应包含 #include")
endif()

# 2) toolHeader 存在、没有工具：TOOL_COUNT = 0
set(toolHeader ${workDir}/Tool.h)
file(WRITE ${toolHeader} "// 测试用工具声明头\n")
set(outputEmpty ${workDir}/CatalogEmpty.cpp)
GenerateToolCatalog(${outputEmpty} ${toolHeader})
file(READ ${outputEmpty} emptyContent)
if(NOT emptyContent MATCHES "TOOL_COUNT = 0")
    message(FATAL_ERROR "没有工具时 TOOL_COUNT 应为 0")
endif()

# 3) 三个工具：按 snake_case 升序排列
set(outputSorted ${workDir}/CatalogSorted.cpp)
GenerateToolCatalog(${outputSorted} ${toolHeader}
    A/UciGet.cpp
    B/ElfInspect.cpp
    A/SystemInfo.cpp
)
file(READ ${outputSorted} sortedContent)
set(elfPos -1)
set(systemPos -1)
set(uciPos -1)
string(FIND "${sortedContent}" "&ElfInspect::SPEC" elfPos)
string(FIND "${sortedContent}" "&SystemInfo::SPEC" systemPos)
string(FIND "${sortedContent}" "&UciGet::SPEC" uciPos)
if(elfPos LESS 0 OR systemPos LESS 0 OR uciPos LESS 0)
    message(FATAL_ERROR "生成内容缺少工具 SPEC 指针")
endif()
if(NOT elfPos LESS systemPos OR NOT systemPos LESS uciPos)
    message(FATAL_ERROR "工具 SPEC 指针顺序错误，应为 ElfInspect、SystemInfo、UciGet")
endif()
if(NOT sortedContent MATCHES "TOOL_COUNT = 3")
    message(FATAL_ERROR "TOOL_COUNT 应为 3")
endif()

# 4) 重复工具名必须失败：用子进程运行临时脚本并检查返回值
set(duplicateScript ${workDir}/ToolCatalogDuplicate.cmake)
file(WRITE ${duplicateScript}
"if(\"\${projectDir}\" STREQUAL \"\" OR \"\${outputFile}\" STREQUAL \"\")
    message(FATAL_ERROR \"缺少参数\")
endif()
include(\"\${projectDir}/Cmake/ToolCatalog.cmake\")
GenerateToolCatalog(\"\${outputFile}\" \"\${toolHeader}\"
    \"\${sourceOne}\"
    \"\${sourceTwo}\"
)
")
execute_process(
    COMMAND ${CMAKE_COMMAND}
        -DprojectDir=${projectDir}
        -DtoolHeader=${toolHeader}
        -DoutputFile=${workDir}/CatalogDuplicate.cpp
        "-DsourceOne=A/UciGet.cpp"
        "-DsourceTwo=B/UciGet.cpp"
        -P ${duplicateScript}
    RESULT_VARIABLE duplicateResult
    OUTPUT_VARIABLE duplicateOutput
    ERROR_VARIABLE duplicateError
)
if(duplicateResult EQUAL 0)
    message(FATAL_ERROR "工具名重复时子进程应当失败")
endif()
if(NOT duplicateError MATCHES "工具名重复")
    message(FATAL_ERROR "工具名重复时缺少预期错误信息：${duplicateError}")
endif()
