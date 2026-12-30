# 电脑端构建脚本：编译 openwrt-mcp 和它的测试；支持 Windows（MSVC）和 Linux（gcc/clang）。
# SPDX-License-Identifier: GPL-3.0-only

cmake_minimum_required(VERSION 3.20)

if(NOT WIN32)
    set(CMAKE_CXX_IMPLICIT_LINK_LIBRARIES "")
    project(OpenWrtMcpDesktop VERSION 0.1.0 LANGUAGES C CXX)
else()
    project(OpenWrtMcpDesktop VERSION 0.1.0 LANGUAGES CXX)
endif()

if(MSVC)
    string(REGEX REPLACE "/EHsc|/GR" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND (CMAKE_CXX_COMPILER_ID STREQUAL "GNU" OR CMAKE_CXX_COMPILER_ID STREQUAL "Clang"))
    find_package(Threads REQUIRED)
else()
    message(FATAL_ERROR "电脑端只支持 Windows（MSVC）和 Linux（gcc 或 clang）")
endif()

option(ENABLE_DESKTOP_SANITIZERS "是否启用电脑端 sanitizer" OFF)
option(ENABLE_DESKTOP_STATIC "是否静态链接电脑端程序" ON)

set(sharedRoot ${CMAKE_CURRENT_SOURCE_DIR}/..)

function(ApplyDesktopOptions targetName)
    set_target_properties(${targetName} PROPERTIES
        CXX_STANDARD 17
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    if(MSVC)
        set_target_properties(${targetName} PROPERTIES
            MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>"
        )
        target_compile_options(${targetName} PRIVATE
            /utf-8
            /W4
            /WX
            /permissive-
            /GR-
            /Zc:threadSafeInit-
        )
        target_compile_definitions(${targetName} PRIVATE
            WIN32_LEAN_AND_MEAN
            NOMINMAX
            UNICODE
            _UNICODE
            _CRT_SECURE_NO_WARNINGS
            _HAS_EXCEPTIONS=0
            OPENWRT_MCP_VERSION="${PROJECT_VERSION}"
        )
    else()
        target_compile_options(${targetName} PRIVATE
            $<$<COMPILE_LANGUAGE:CXX>:-nostdinc++>
            $<$<COMPILE_LANGUAGE:CXX>:-fno-exceptions>
            $<$<COMPILE_LANGUAGE:CXX>:-fno-rtti>
            $<$<COMPILE_LANGUAGE:CXX>:-fno-threadsafe-statics>
            $<$<COMPILE_LANGUAGE:CXX>:-Wall>
            $<$<COMPILE_LANGUAGE:CXX>:-Wextra>
            $<$<COMPILE_LANGUAGE:CXX>:-Wshadow>
            $<$<COMPILE_LANGUAGE:CXX>:-Wconversion>
            $<$<COMPILE_LANGUAGE:CXX>:-Werror>
            $<$<CONFIG:Release>:-ffunction-sections>
            $<$<CONFIG:Release>:-fdata-sections>
        )
        target_compile_definitions(${targetName} PRIVATE
            OPENWRT_MCP_VERSION="${PROJECT_VERSION}"
        )
        if(ENABLE_DESKTOP_SANITIZERS)
            target_compile_options(${targetName} PRIVATE
                $<$<COMPILE_LANGUAGE:CXX>:-fno-omit-frame-pointer>
                $<$<COMPILE_LANGUAGE:CXX>:-fsanitize=address,undefined>
                $<$<COMPILE_LANGUAGE:CXX>:-fno-sanitize=vptr>
                $<$<COMPILE_LANGUAGE:CXX>:-fno-sanitize-recover=all>
            )
            target_link_options(${targetName} PRIVATE -fsanitize=address,undefined)
        endif()
        get_target_property(targetType ${targetName} TYPE)
        if(targetType STREQUAL "EXECUTABLE")
            set_target_properties(${targetName} PROPERTIES LINKER_LANGUAGE C)
            target_link_options(${targetName} PRIVATE
                $<$<CONFIG:Release>:-Wl,--gc-sections>
                $<$<CONFIG:Release>:-s>
            )
        endif()
    endif()
    target_include_directories(${targetName} PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/Source
        ${CMAKE_CURRENT_SOURCE_DIR}/Tests
        ${sharedRoot}/Source
        ${sharedRoot}/Tests
    )
endfunction()

file(GLOB_RECURSE desktopSources CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/Source/*.cpp)
set(desktopEntryFile ${CMAKE_CURRENT_SOURCE_DIR}/Source/Main.cpp)
if(desktopEntryFile IN_LIST desktopSources)
    list(REMOVE_ITEM desktopSources ${desktopEntryFile})
endif()

if(MSVC)
    list(FILTER desktopSources EXCLUDE REGEX "/Source/Platform/Posix/")
else()
    list(FILTER desktopSources EXCLUDE REGEX "/Source/Platform/Windows/")
    list(FILTER desktopSources EXCLUDE REGEX "/Source/Process/CommandLine\\.cpp$")
    list(FILTER desktopSources EXCLUDE REGEX "/Source/Text/WideText\\.cpp$")
endif()
list(FILTER desktopSources EXCLUDE REGEX "/Source/Config/")
list(FILTER desktopSources EXCLUDE REGEX "/Source/Process/(ChildProcess|LineReader)\\.cpp$")
list(FILTER desktopSources EXCLUDE REGEX "/Source/Catalog/ToolCatalog\\.cpp$")

set(builtinToolsJson ${CMAKE_CURRENT_SOURCE_DIR}/Catalog/DeviceTools.json)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${builtinToolsJson}")
file(READ "${builtinToolsJson}" builtinToolsHex HEX)
string(REGEX REPLACE "([0-9a-f][0-9a-f])" "0x\\1," builtinToolsBytes "${builtinToolsHex}")
string(REPLACE "0x0d," "" builtinToolsBytes "${builtinToolsBytes}")
string(REGEX REPLACE "((0x[0-9a-f][0-9a-f],){32})" "\\1\n    " builtinToolsBytes "${builtinToolsBytes}")
set(builtinToolsDataCpp ${CMAKE_CURRENT_BINARY_DIR}/Generated/BuiltinToolsData.cpp)
file(CONFIGURE
    OUTPUT "${builtinToolsDataCpp}"
    CONTENT "// 本文件由构建脚本自动生成，请勿手工编辑。\n#include \"Catalog/BuiltinTools.h\"\nnamespace Catalog {\nconst unsigned char BUILTIN_TOOLS_DATA[] = {\n    @builtinToolsBytes@\n};\nconst size_t BUILTIN_TOOLS_LENGTH = sizeof(BUILTIN_TOOLS_DATA);\n}\n"
    @ONLY
)

set(sharedCoreSources
    ${sharedRoot}/Source/Base/Arena.cpp
    ${sharedRoot}/Source/Base/Status.cpp
    ${sharedRoot}/Source/Base/TextView.cpp
    ${sharedRoot}/Source/Base/TextBuffer.cpp
    ${sharedRoot}/Source/Base/Runtime.cpp
    ${sharedRoot}/Source/Json/JsonWriter.cpp
)
if(MSVC)
    set_source_files_properties(${sharedCoreSources} PROPERTIES COMPILE_OPTIONS "/WX-")
endif()

add_library(OpenWrtMcpDesktopCore STATIC
    ${desktopSources}
    ${builtinToolsDataCpp}
    ${sharedCoreSources}
)
if(MSVC)
    target_link_libraries(OpenWrtMcpDesktopCore PUBLIC shell32 ws2_32)
else()
    target_link_libraries(OpenWrtMcpDesktopCore PUBLIC Threads::Threads)
endif()
ApplyDesktopOptions(OpenWrtMcpDesktopCore)

if(EXISTS ${desktopEntryFile})
    add_executable(OpenWrtMcpDesktop ${desktopEntryFile})
    set_target_properties(OpenWrtMcpDesktop PROPERTIES OUTPUT_NAME openwrt-mcp)
    target_link_libraries(OpenWrtMcpDesktop PRIVATE OpenWrtMcpDesktopCore)
    ApplyDesktopOptions(OpenWrtMcpDesktop)
    if(NOT MSVC AND ENABLE_DESKTOP_STATIC AND NOT ENABLE_DESKTOP_SANITIZERS)
        target_link_options(OpenWrtMcpDesktop PRIVATE $<$<CONFIG:Release>:-static>)
    endif()
endif()

option(ENABLE_DESKTOP_TESTS "是否编译电脑端测试" ON)
if(ENABLE_DESKTOP_TESTS)
    enable_testing()
    file(GLOB_RECURSE desktopTestSources CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/Tests/Unit/*Test.cpp)
    if(NOT MSVC)
        list(FILTER desktopTestSources EXCLUDE REGEX "/Tests/Unit/Process/CommandLineTest\\.cpp$")
        list(FILTER desktopTestSources EXCLUDE REGEX "/Tests/Unit/Text/WideTextTest\\.cpp$")
    endif()
    list(FILTER desktopTestSources EXCLUDE REGEX "/Tests/Unit/Config/")
    list(FILTER desktopTestSources EXCLUDE REGEX "/Tests/Unit/Process/(ChildProcess|LineReader)Test\\.cpp$")
    list(FILTER desktopTestSources EXCLUDE REGEX "/Tests/Unit/Catalog/ToolCatalogTest\\.cpp$")

    add_executable(OpenWrtMcpDesktopTests
        ${sharedRoot}/Tests/Support/TestFramework.cpp
        ${sharedRoot}/Tests/Support/TestMain.cpp
        ${CMAKE_CURRENT_SOURCE_DIR}/Tests/Support/TestDirectory.cpp
        ${desktopTestSources}
    )
    target_link_libraries(OpenWrtMcpDesktopTests PRIVATE OpenWrtMcpDesktopCore)
    ApplyDesktopOptions(OpenWrtMcpDesktopTests)
    add_test(NAME DesktopUnitTests COMMAND OpenWrtMcpDesktopTests)

    set(platformHelperFile ${CMAKE_CURRENT_SOURCE_DIR}/Tests/PlatformHelper/PlatformHelper.cpp)
    add_executable(PlatformHelper ${platformHelperFile})
    target_link_libraries(PlatformHelper PRIVATE OpenWrtMcpDesktopCore)
    ApplyDesktopOptions(PlatformHelper)
    add_dependencies(OpenWrtMcpDesktopTests PlatformHelper)
    target_compile_definitions(OpenWrtMcpDesktopTests PRIVATE
        PLATFORM_HELPER_PATH="$<TARGET_FILE:PlatformHelper>"
    )

    set(fakeSshFile ${CMAKE_CURRENT_SOURCE_DIR}/Tests/FakeSsh/FakeSsh.cpp)
    if(EXISTS ${fakeSshFile})
        add_executable(FakeSsh ${fakeSshFile})
        target_link_libraries(FakeSsh PRIVATE OpenWrtMcpDesktopCore)
        ApplyDesktopOptions(FakeSsh)
        add_dependencies(OpenWrtMcpDesktopTests FakeSsh)
        target_compile_definitions(OpenWrtMcpDesktopTests PRIVATE
            FAKE_SSH_PATH="$<TARGET_FILE:FakeSsh>"
        )
        if(EXISTS ${desktopEntryFile})
            add_dependencies(OpenWrtMcpDesktopTests OpenWrtMcpDesktop)
            target_compile_definitions(OpenWrtMcpDesktopTests PRIVATE
                DESKTOP_PROGRAM_PATH="$<TARGET_FILE:OpenWrtMcpDesktop>"
            )
        endif()
    endif()
endif()
