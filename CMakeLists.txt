# 顶层构建脚本：定义项目、工具目录、核心库与可选测试。
# SPDX-License-Identifier: GPL-3.0-only

cmake_minimum_required(VERSION 3.20)
project(OpenWrtMcp VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
# 避免 CMake 自动把 libstdc++ 加到 C++ 链接库中
set(CMAKE_CXX_IMPLICIT_LINK_LIBRARIES "")

# 非 Linux 系统上不编译设备端；Windows 上编译电脑端 openwrt-mcp.exe
if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
    include(${PROJECT_SOURCE_DIR}/Cmake/BrowseOnly.cmake)
    AddBrowseTarget()
    if(WIN32 AND MSVC)
        enable_testing()
        add_subdirectory(Desktop)
    endif()
    return()
endif()

option(ENABLE_TESTS "是否启用单元测试" ON)
option(ENABLE_FUZZ "是否启用 libFuzzer 目标" OFF)
option(ENABLE_SANITIZERS "是否启用 ASan 与 UBSan" OFF)

list(APPEND CMAKE_MODULE_PATH ${PROJECT_SOURCE_DIR}/Cmake)
include(CompilerOptions)
include(ThirdParty)
include(ToolCatalog)
include(PluginCatalog)

# 收集项目源文件，去掉入口文件 Source/Main.cpp
file(GLOB_RECURSE projectSources CONFIGURE_DEPENDS ${PROJECT_SOURCE_DIR}/Source/*.cpp)
set(projectEntryFile ${PROJECT_SOURCE_DIR}/Source/Main.cpp)
if(projectEntryFile IN_LIST projectSources)
    list(REMOVE_ITEM projectSources ${projectEntryFile})
endif()

# 收集工具源文件并生成工具目录
file(GLOB toolSources CONFIGURE_DEPENDS ${PROJECT_SOURCE_DIR}/Source/Tools/*/*.cpp)
set(toolCatalogFile ${CMAKE_BINARY_DIR}/Generated/ToolCatalog.cpp)
GenerateToolCatalog(${toolCatalogFile} ${PROJECT_SOURCE_DIR}/Source/Tools/Tool.h ${toolSources})

# 收集插件描述文件并生成插件目录
file(GLOB pluginDocuments CONFIGURE_DEPENDS ${PROJECT_SOURCE_DIR}/Plugins/*.json)
set(pluginCatalogFile ${CMAKE_BINARY_DIR}/Generated/PluginCatalog.cpp)
GeneratePluginCatalog(${pluginCatalogFile} ${pluginDocuments})
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${pluginDocuments})

# 核心静态库
add_library(OpenWrtMcpCore STATIC ${projectSources} ${toolCatalogFile} ${pluginCatalogFile})
target_link_libraries(OpenWrtMcpCore PUBLIC
    ThirdPartyUbus
    ThirdPartyUci
    ThirdPartyUbox
    PkgConfig::JSONC
)
ApplyProjectOptions(OpenWrtMcpCore)

# 模糊测试：给核心库插桩，才能得到覆盖率反馈并查出越界；第三方静态库不加
if(ENABLE_FUZZ)
    if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
        message(FATAL_ERROR "ENABLE_FUZZ 仅支持 Clang 编译器")
    endif()
    target_compile_options(OpenWrtMcpCore PRIVATE
        $<$<COMPILE_LANGUAGE:CXX>:-fsanitize=fuzzer-no-link,address>)
    # 链接核心库的测试程序也需要 ASan 运行库
    target_link_options(OpenWrtMcpCore PUBLIC -fsanitize=address)
endif()

# 可执行程序，只有入口文件存在时才建立
if(EXISTS ${projectEntryFile})
    add_executable(OpenWrtMcpProgram ${projectEntryFile})
    set_target_properties(OpenWrtMcpProgram PROPERTIES OUTPUT_NAME openwrt-mcp)
    target_link_libraries(OpenWrtMcpProgram PRIVATE OpenWrtMcpCore)
    ApplyProjectOptions(OpenWrtMcpProgram)
    install(TARGETS OpenWrtMcpProgram DESTINATION sbin)
endif()

if(ENABLE_TESTS)
    enable_testing()
    add_subdirectory(Tests)
endif()
