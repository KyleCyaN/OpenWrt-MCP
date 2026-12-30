# 远程构建：选中 OpenWrtMcpRemoteBuild 目标再点“构建”时，把源码传到 Linux 虚拟机，在 Docker 容器里编译设备端程序；“全部构建”不会触发它。
# SPDX-License-Identifier: GPL-3.0-only

function(AddRemoteBuildTargets)
    set(REMOTE_BUILD_HOST "" CACHE STRING "远程编译用的 Linux 主机，形如 user@host；留空则不启用远程编译")
    set(REMOTE_BUILD_DIRECTORY "/var/tmp/openwrt-mcp-build" CACHE STRING "虚拟机上的构建目录")
    set(REMOTE_BUILD_IMAGE "openwrt-mcp-build" CACHE STRING "远程编译用的 Docker 镜像")

    if(REMOTE_BUILD_HOST STREQUAL "")
        message(STATUS "没有设置 REMOTE_BUILD_HOST：不启用远程编译")
        return()
    endif()

    if(NOT REMOTE_BUILD_HOST MATCHES "^[A-Za-z0-9_.-]+@[A-Za-z0-9.-]+$")
        message(FATAL_ERROR "REMOTE_BUILD_HOST 必须形如 user@host：${REMOTE_BUILD_HOST}")
    endif()
    if(NOT REMOTE_BUILD_DIRECTORY MATCHES "^/[A-Za-z0-9_./-]+$" OR REMOTE_BUILD_DIRECTORY MATCHES "\\.\\.")
        message(FATAL_ERROR "REMOTE_BUILD_DIRECTORY 必须是绝对路径且不含 ..：${REMOTE_BUILD_DIRECTORY}")
    endif()
    if(NOT REMOTE_BUILD_IMAGE MATCHES "^[a-z0-9][a-z0-9_.:/-]*$")
        message(FATAL_ERROR "REMOTE_BUILD_IMAGE 不是合法的镜像名：${REMOTE_BUILD_IMAGE}")
    endif()

    find_program(REMOTE_BUILD_SSH_PROGRAM ssh)
    find_program(REMOTE_BUILD_SCP_PROGRAM scp)
    if(NOT REMOTE_BUILD_SSH_PROGRAM OR NOT REMOTE_BUILD_SCP_PROGRAM)
        message(WARNING "找不到 ssh 或 scp：不能远程编译，点“构建”只会创建目标而不会编译")
        return()
    endif()

    if(CMAKE_BUILD_TYPE STREQUAL "Release"
        OR CMAKE_BUILD_TYPE STREQUAL "RelWithDebInfo"
        OR CMAKE_BUILD_TYPE STREQUAL "MinSizeRel")
        set(remoteBuildType "Release")
    else()
        set(remoteBuildType "Debug")
    endif()

    set(sshOptions
        "-DsshProgram=${REMOTE_BUILD_SSH_PROGRAM}"
        "-DscpProgram=${REMOTE_BUILD_SCP_PROGRAM}"
        "-DremoteHost=${REMOTE_BUILD_HOST}"
        "-DremoteDirectory=${REMOTE_BUILD_DIRECTORY}"
        "-DremoteImage=${REMOTE_BUILD_IMAGE}"
        "-DbuildType=${remoteBuildType}"
        "-DoutputDir=${CMAKE_BINARY_DIR}"
        "-DprojectDir=${PROJECT_SOURCE_DIR}"
    )

    add_custom_target(OpenWrtMcpRemoteBuild
        COMMAND ${CMAKE_COMMAND} ${sshOptions} "-Dmode=build"
            -P ${PROJECT_SOURCE_DIR}/Cmake/RunRemoteBuild.cmake
        COMMENT "在虚拟机上编译"
        USES_TERMINAL
        VERBATIM
    )
    add_custom_target(OpenWrtMcpRemoteTest
        COMMAND ${CMAKE_COMMAND} ${sshOptions} "-Dmode=test"
            -P ${PROJECT_SOURCE_DIR}/Cmake/RunRemoteBuild.cmake
        COMMENT "在虚拟机上编译并测试"
        USES_TERMINAL
        VERBATIM
    )
endfunction()
