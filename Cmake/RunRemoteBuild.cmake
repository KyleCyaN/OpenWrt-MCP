# 远程构建脚本：cmake -P 运行，把源码传到虚拟机编译，再把结果取回来。
# SPDX-License-Identifier: GPL-3.0-only

cmake_minimum_required(VERSION 3.20)

# 检查参数
foreach(requiredName projectDir outputDir remoteHost remoteDirectory remoteImage buildType mode sshProgram scpProgram)
    if(NOT DEFINED ${requiredName})
        message(FATAL_ERROR "缺少参数：${requiredName}")
    endif()
endforeach()
foreach(requiredName outputDir remoteHost remoteDirectory remoteImage buildType mode sshProgram scpProgram)
    if("${${requiredName}}" STREQUAL "")
        message(FATAL_ERROR "参数不能为空：${requiredName}")
    endif()
endforeach()

# 远程命令用的公共参数；ssh 额外加 -n 避免等待标准输入
set(connectionOptions -o BatchMode=yes -o ConnectTimeout=10)

# 1) 打包源码，包内是相对路径
set(packageItems)
foreach(packageItem CMakeLists.txt .clang-tidy Cmake Source Tests Scripts Plugins)
    if(EXISTS "${projectDir}/${packageItem}")
        list(APPEND packageItems "${packageItem}")
    endif()
endforeach()
execute_process(
    COMMAND ${CMAKE_COMMAND} -E tar cf "${outputDir}/Source.tar" --format=gnutar ${packageItems}
    WORKING_DIRECTORY "${projectDir}"
    RESULT_VARIABLE stepResult
)
if(NOT stepResult EQUAL 0)
    message(FATAL_ERROR "打包源码失败：${stepResult}")
endif()

# 2) 在虚拟机上建立收件目录
execute_process(
    COMMAND "${sshProgram}" -n ${connectionOptions} "${remoteHost}" mkdir -p "${remoteDirectory}/Incoming"
    RESULT_VARIABLE stepResult
)
if(NOT stepResult EQUAL 0)
    message(FATAL_ERROR "连不上虚拟机 ${remoteHost}。请检查虚拟机是否已开机，以及能否免密 SSH 登录。")
endif()

# 3) 上传源码包和远程脚本；本地文件用相对路径，避免 Windows 盘符被 scp 当成主机名
execute_process(
    COMMAND "${scpProgram}" -q ${connectionOptions} Source.tar "${remoteHost}:${remoteDirectory}/Incoming/Source.tar"
    WORKING_DIRECTORY "${outputDir}"
    RESULT_VARIABLE stepResult
)
if(NOT stepResult EQUAL 0)
    message(FATAL_ERROR "上传源码包失败：${stepResult}")
endif()
execute_process(
    COMMAND "${scpProgram}" -q ${connectionOptions} RemoteBuild.sh "${remoteHost}:${remoteDirectory}/Incoming/RemoteBuild.sh"
    WORKING_DIRECTORY "${projectDir}/Scripts"
    RESULT_VARIABLE stepResult
)
if(NOT stepResult EQUAL 0)
    message(FATAL_ERROR "上传远程脚本失败：${stepResult}")
endif()

# 4) 在虚拟机的 Docker 容器里编译；显示路径用正斜杠
string(REPLACE "\\" "/" displayPath "${projectDir}")
if(NOT displayPath MATCHES "^[A-Za-z0-9_./: -]+$")
    set(displayPath "")
endif()
set(remoteCommand "sed -i 's/\\r$//' ${remoteDirectory}/Incoming/RemoteBuild.sh && bash ${remoteDirectory}/Incoming/RemoteBuild.sh ${remoteDirectory} ${remoteImage} ${buildType} ${mode} '${displayPath}'")
# 虚拟机输出 UTF-8，不指定时 Windows 会按控制台编码解读，中文变成乱码
execute_process(
    COMMAND "${sshProgram}" -n ${connectionOptions} "${remoteHost}" "${remoteCommand}"
    RESULT_VARIABLE stepResult
    ENCODING UTF-8
)
if(NOT stepResult EQUAL 0)
    if(mode STREQUAL "build")
        message(FATAL_ERROR "虚拟机上的编译失败，错误见上面的输出")
    else()
        message(FATAL_ERROR "虚拟机上的测试失败，错误见上面的输出")
    endif()
endif()

# 5) 取回主程序；测试模式只编译和测试，不取回
if(NOT mode STREQUAL "test")
    execute_process(
        COMMAND "${sshProgram}" -n ${connectionOptions} "${remoteHost}"
            test -f "${remoteDirectory}/Build/${buildType}/openwrt-mcp"
        RESULT_VARIABLE probeResult
    )
    if(probeResult EQUAL 0)
        execute_process(
            COMMAND "${scpProgram}" -q ${connectionOptions}
                "${remoteHost}:${remoteDirectory}/Build/${buildType}/openwrt-mcp" openwrt-mcp
            WORKING_DIRECTORY "${outputDir}"
            RESULT_VARIABLE stepResult
        )
        if(NOT stepResult EQUAL 0)
            message(FATAL_ERROR "取回主程序失败：${stepResult}")
        endif()
        message(STATUS "主程序已取回到：${outputDir}/openwrt-mcp")
    elseif(probeResult EQUAL 1)
        message(STATUS "主程序还没有加入项目，只编译了库和测试")
    else()
        message(FATAL_ERROR "连不上虚拟机 ${remoteHost}。请检查虚拟机是否已开机，以及能否免密 SSH 登录。")
    endif()
endif()
