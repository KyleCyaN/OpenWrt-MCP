# 非 Linux 系统：只加载源码供 IDE 浏览，不能编译。
# SPDX-License-Identifier: GPL-3.0-only
# 目标带 EXCLUDE_FROM_ALL，点“全部构建”不会编译它，也就不会因为平台报错。

function(AddBrowseTarget)
    message(STATUS "当前系统不是 Linux：设备端程序要选中 OpenWrtMcpRemoteBuild 目标，由虚拟机编译")

    file(GLOB_RECURSE browseSources CONFIGURE_DEPENDS
        ${PROJECT_SOURCE_DIR}/Source/*.h
        ${PROJECT_SOURCE_DIR}/Source/*.cpp
        ${PROJECT_SOURCE_DIR}/Tests/*.h
        ${PROJECT_SOURCE_DIR}/Tests/*.cpp
    )
    if(browseSources)
        add_library(OpenWrtMcpBrowse OBJECT EXCLUDE_FROM_ALL ${browseSources})
        target_include_directories(OpenWrtMcpBrowse PRIVATE
            ${PROJECT_SOURCE_DIR}/Source
            ${PROJECT_SOURCE_DIR}/Tests
        )
        target_compile_features(OpenWrtMcpBrowse PRIVATE cxx_std_17)
    endif()

    include(${PROJECT_SOURCE_DIR}/Cmake/RemoteBuild.cmake)
    AddRemoteBuildTargets()
endfunction()
