# 第三方依赖：不通过 add_subdirectory 引入，直接列出源文件构建静态库。
# SPDX-License-Identifier: GPL-3.0-only
# 三个静态库均为 C 编译，不套用 ApplyProjectOptions。

# 版本号只有一处，第三方目录由调用方传入时不会访问网络
include(${PROJECT_SOURCE_DIR}/Cmake/ThirdPartyVersions.cmake)

# libubox：目录未指定时自动下载
if(NOT "${LIBUBOX_SOURCE_DIR}" STREQUAL "")
    if(NOT EXISTS "${LIBUBOX_SOURCE_DIR}")
        message(FATAL_ERROR "第三方源码目录不存在：LIBUBOX_SOURCE_DIR=${LIBUBOX_SOURCE_DIR}")
    endif()
else()
    # SOURCE_SUBDIR 指向一个不存在的目录，这样 FetchContent 只下载，不会把对方的 CMake 工程加进来
    include(FetchContent)
    FetchContent_Declare(libubox
        GIT_REPOSITORY https://github.com/openwrt/libubox
        GIT_TAG ${LIBUBOX_COMMIT}
        SOURCE_SUBDIR NoCMakeProject
    )
    FetchContent_MakeAvailable(libubox)
    set(LIBUBOX_SOURCE_DIR ${libubox_SOURCE_DIR})
endif()

# ubus：目录未指定时自动下载
if(NOT "${UBUS_SOURCE_DIR}" STREQUAL "")
    if(NOT EXISTS "${UBUS_SOURCE_DIR}")
        message(FATAL_ERROR "第三方源码目录不存在：UBUS_SOURCE_DIR=${UBUS_SOURCE_DIR}")
    endif()
else()
    # SOURCE_SUBDIR 指向一个不存在的目录，这样 FetchContent 只下载，不会把对方的 CMake 工程加进来
    include(FetchContent)
    FetchContent_Declare(ubus
        GIT_REPOSITORY https://github.com/openwrt/ubus
        GIT_TAG ${UBUS_COMMIT}
        SOURCE_SUBDIR NoCMakeProject
    )
    FetchContent_MakeAvailable(ubus)
    set(UBUS_SOURCE_DIR ${ubus_SOURCE_DIR})
endif()

# uci：目录未指定时自动下载
if(NOT "${UCI_SOURCE_DIR}" STREQUAL "")
    if(NOT EXISTS "${UCI_SOURCE_DIR}")
        message(FATAL_ERROR "第三方源码目录不存在：UCI_SOURCE_DIR=${UCI_SOURCE_DIR}")
    endif()
else()
    # SOURCE_SUBDIR 指向一个不存在的目录，这样 FetchContent 只下载，不会把对方的 CMake 工程加进来
    include(FetchContent)
    FetchContent_Declare(uci
        GIT_REPOSITORY https://github.com/openwrt/uci
        GIT_TAG ${UCI_COMMIT}
        SOURCE_SUBDIR NoCMakeProject
    )
    FetchContent_MakeAvailable(uci)
    set(UCI_SOURCE_DIR ${uci_SOURCE_DIR})
endif()

find_package(PkgConfig REQUIRED)
pkg_check_modules(JSONC REQUIRED IMPORTED_TARGET json-c)

# 第三方库公共编译参数
function(ConfigureThirdPartyLibrary targetName)
    target_compile_options(${targetName} PRIVATE -std=gnu99 -w)
endfunction()

# libubox：头文件放到 ThirdPartyInclude/libubox/ 下，上层按 <libubox/xxx.h> 包含
set(thirdPartyIncludeDir ${CMAKE_BINARY_DIR}/ThirdPartyInclude)
file(GLOB libuboxHeaders ${LIBUBOX_SOURCE_DIR}/*.h)
file(COPY ${libuboxHeaders} DESTINATION ${thirdPartyIncludeDir}/libubox)

add_library(ThirdPartyUbox STATIC
    ${LIBUBOX_SOURCE_DIR}/avl.c
    ${LIBUBOX_SOURCE_DIR}/avl-cmp.c
    ${LIBUBOX_SOURCE_DIR}/blob.c
    ${LIBUBOX_SOURCE_DIR}/blobmsg.c
    ${LIBUBOX_SOURCE_DIR}/uloop.c
    ${LIBUBOX_SOURCE_DIR}/usock.c
    ${LIBUBOX_SOURCE_DIR}/ustream.c
    ${LIBUBOX_SOURCE_DIR}/ustream-fd.c
    ${LIBUBOX_SOURCE_DIR}/vlist.c
    ${LIBUBOX_SOURCE_DIR}/utils.c
    ${LIBUBOX_SOURCE_DIR}/safe_list.c
    ${LIBUBOX_SOURCE_DIR}/runqueue.c
    ${LIBUBOX_SOURCE_DIR}/md5.c
    ${LIBUBOX_SOURCE_DIR}/kvlist.c
    ${LIBUBOX_SOURCE_DIR}/ulog.c
    ${LIBUBOX_SOURCE_DIR}/base64.c
    ${LIBUBOX_SOURCE_DIR}/udebug.c
    ${LIBUBOX_SOURCE_DIR}/udebug-remote.c
    ${LIBUBOX_SOURCE_DIR}/blobmsg_json.c
)
ConfigureThirdPartyLibrary(ThirdPartyUbox)
target_include_directories(ThirdPartyUbox SYSTEM PUBLIC ${thirdPartyIncludeDir})
# blobmsg_json.c 使用 json-c
target_link_libraries(ThirdPartyUbox PUBLIC PkgConfig::JSONC)

# ubus
add_library(ThirdPartyUbus STATIC
    ${UBUS_SOURCE_DIR}/libubus.c
    ${UBUS_SOURCE_DIR}/libubus-io.c
    ${UBUS_SOURCE_DIR}/libubus-obj.c
    ${UBUS_SOURCE_DIR}/libubus-sub.c
    ${UBUS_SOURCE_DIR}/libubus-req.c
    ${UBUS_SOURCE_DIR}/libubus-acl.c
)
ConfigureThirdPartyLibrary(ThirdPartyUbus)
target_compile_definitions(ThirdPartyUbus PRIVATE
    UBUS_MAX_MSGLEN=1048576
    "UBUS_UNIX_SOCKET=\"/var/run/ubus/ubus.sock\""
)
target_include_directories(ThirdPartyUbus SYSTEM PUBLIC ${UBUS_SOURCE_DIR})
target_link_libraries(ThirdPartyUbus PUBLIC ThirdPartyUbox)

# uci：uci.h 会包含 uci_config.h，在构建目录生成一个只有注释的版本，不写源码目录
set(uciIncludeDir ${thirdPartyIncludeDir}/uci)
file(CONFIGURE OUTPUT ${uciIncludeDir}/uci_config.h CONTENT "/* 构建期占位配置文件，由构建脚本生成。 */\n" @ONLY)

add_library(ThirdPartyUci STATIC
    ${UCI_SOURCE_DIR}/libuci.c
    ${UCI_SOURCE_DIR}/file.c
    ${UCI_SOURCE_DIR}/util.c
    ${UCI_SOURCE_DIR}/delta.c
    ${UCI_SOURCE_DIR}/parse.c
    ${UCI_SOURCE_DIR}/blob.c
)
ConfigureThirdPartyLibrary(ThirdPartyUci)
target_compile_definitions(ThirdPartyUci PRIVATE "UCI_PREFIX=\"/usr\"")
target_include_directories(ThirdPartyUci SYSTEM PUBLIC ${uciIncludeDir} ${UCI_SOURCE_DIR})
target_link_libraries(ThirdPartyUci PUBLIC ThirdPartyUbox)
