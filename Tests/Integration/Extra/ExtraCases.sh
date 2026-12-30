#!/usr/bin/env bash
# 调试、抓包、安装、容器和代理的容器集成测试
# SPDX-License-Identifier: GPL-3.0-only
# 用法：bash Tests/Integration/Extra/ExtraCases.sh --container 容器名

set -euo pipefail

modernVersion="2026-07-28"

containerName=""
passCount=0
failCount=0
skipCount=0
allRepliesFile="$(mktemp)"
trap 'rm -f "${allRepliesFile}"' EXIT

# 打印用法
PrintUsage() {
    cat >&2 <<'EOF'
用法：bash Tests/Integration/Extra/ExtraCases.sh --container 容器名
  --container 容器名  已安装软件包的官方 x86_64 rootfs 容器
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --container)
            if [ $# -lt 2 ]; then
                PrintUsage
                exit 64
            fi
            containerName="$2"
            shift 2
            ;;
        *)
            PrintUsage
            exit 64
            ;;
    esac
done

if [ -z "${containerName}" ]; then
    PrintUsage
    exit 64
fi

if ! command -v docker > /dev/null 2>&1; then
    echo "缺少依赖命令：docker" >&2
    exit 69
fi

# 输出一条用例结果
RecordCase() {
    local caseName="$1"
    local caseResult="$2"
    if [ "${caseResult}" = "通过" ]; then
        passCount=$((passCount + 1))
    else
        failCount=$((failCount + 1))
    fi
    echo "${caseResult}：${caseName}"
}

# 记录带回复的用例结果，失败时向标准错误打印回复前 600 字节
RecordReply() {
    local caseName="$1"
    local caseResult="$2"
    local reply="$3"
    if [ "${caseResult}" = "失败" ]; then
        printf '失败回复(%s): %.600s\n' "${caseName}" "${reply}" >&2
    fi
    RecordCase "${caseName}" "${caseResult}"
}

# 检查服务是否在 procd 中运行
IsServiceRunning() {
    local serviceName="$1"
    local ubusOut
    ubusOut="$(docker exec "${containerName}" ubus call service list "{\"name\":\"${serviceName}\"}" 2> /dev/null || true)"
    if ContainsText '"running": true' "${ubusOut}"; then
        return 0
    fi
    return 1
}

# 输出一条跳过用例结果
SkipCase() {
    local caseName="$1"
    local reason="$2"
    skipCount=$((skipCount + 1))
    echo "没有实测：${caseName}（${reason}）"
}

# 判断实际文本里是否包含期望文本
ContainsText() {
    local expectedText="$1"
    local actualText="$2"
    if [[ "${actualText}" == *"${expectedText}"* ]]; then
        return 0
    fi
    return 1
}

# 判断回复是否成功且包含期望文本
IsSuccessReply() {
    local reply="$1"
    local expectedText="$2"
    if ContainsText '"isError":false' "${reply}" \
        && { [ -z "${expectedText}" ] || ContainsText "${expectedText}" "${reply}"; }; then
        return 0
    fi
    return 1
}

# 判断回复是否为非空错误回复
IsErrorReply() {
    local reply="$1"
    if [ -n "${reply}" ] \
        && ! ContainsText '"isError":false' "${reply}" \
        && { ContainsText '"isError":true' "${reply}" || ContainsText '"error":{' "${reply}"; }; then
        return 0
    fi
    return 1
}

# 新版请求的正文
MakeModernLine() {
    local requestId="$1"
    local requestMethod="$2"
    local requestParams="$3"
    printf '{"jsonrpc":"2.0","id":%s,"method":"%s","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"%s","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"integration-test","version":"1.0.0"}}%s}}' \
        "${requestId}" "${requestMethod}" "${modernVersion}" "${requestParams}"
}

# 发送单条 JSON-RPC 请求并返回整行回复
SendRequest() {
    local requestLine="$1"
    local outputFile
    local reply
    outputFile="$(mktemp)"
    printf '%s\n' "${requestLine}" | docker exec -i -e LD_PRELOAD= "${containerName}" openwrt-mcp stdio > "${outputFile}" 2> /dev/null || true
    reply="$(tr -d '\r' < "${outputFile}" | head -n 1)"
    rm -f "${outputFile}"
    printf '%s\n' "${reply}" >> "${allRepliesFile}"
    printf '%s' "${reply}"
}

# 调用指定工具并返回整行回复
CallTool() {
    local toolName="$1"
    local argumentsJson="$2"
    local requestLine
    requestLine="$(MakeModernLine 1 "tools/call" ",\"name\":\"${toolName}\",\"arguments\":${argumentsJson}")"
    SendRequest "${requestLine}"
}

# 从回复中提取 confirmCode（不依赖 jq）
ExtractConfirmCode() {
    local reply="$1"
    printf '%s' "${reply}" \
        | sed -n 's/.*"confirmCode"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
        | grep -oE '^[A-Z2-9]{10}$' \
        | head -n 1 || true
}

# 提取 JSON 字符串字段
ExtractJsonStringField() {
    local fieldName="$1"
    local reply="$2"
    printf '%s' "${reply}" \
        | sed -n "s/.*\"${fieldName}\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" \
        | head -n 1 || true
}

# 提取 JSON 整数字段
ExtractJsonIntField() {
    local fieldName="$1"
    local reply="$2"
    printf '%s' "${reply}" \
        | sed -n "s/.*\"${fieldName}\"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p" \
        | head -n 1 || true
}

# 1. 安装依赖之前检查 tools/list
initialListReply="$(SendRequest "$(MakeModernLine 1 "tools/list" "")")"
if [ -z "${initialListReply}" ]; then
    RecordReply "安装依赖前 tools/list 非空" "失败" "${initialListReply}"
else
    RecordReply "安装依赖前 tools/list 非空" "通过" "${initialListReply}"
fi

for absentTool in process_trace debug_server_start packet_capture container_control proxy_control traffic_stats multiwan_status ddns_status; do
    if ContainsText "\"name\":\"${absentTool}\"" "${initialListReply}"; then
        RecordReply "安装依赖前不含 ${absentTool}" "失败" "${initialListReply}"
    else
        RecordReply "安装依赖前不含 ${absentTool}" "通过" "${initialListReply}"
    fi
done

# 2. 准备依赖与 allow_tool
hasNetwork=0
if docker exec "${containerName}" sh -c 'apk update' > /dev/null 2>&1; then
    hasNetwork=1
fi

hasStrace=0
hasGdbserver=0
hasTcpdump=0
hasSocat=0

if docker exec "${containerName}" sh -c 'apk add strace' > /dev/null 2>&1; then
    hasStrace=1
    RecordCase "安装 strace" "通过"
else
    SkipCase "安装 strace" "apk add strace 失败"
fi

if docker exec "${containerName}" sh -c 'apk add gdbserver' > /dev/null 2>&1; then
    hasGdbserver=1
    RecordCase "安装 gdbserver" "通过"
else
    SkipCase "安装 gdbserver" "apk add gdbserver 失败"
fi

if docker exec "${containerName}" sh -c 'apk add tcpdump-mini' > /dev/null 2>&1; then
    hasTcpdump=1
    RecordCase "安装 tcpdump-mini" "通过"
else
    SkipCase "安装 tcpdump-mini" "apk add tcpdump-mini 失败"
fi

if docker exec "${containerName}" sh -c 'apk add socat' > /dev/null 2>&1; then
    hasSocat=1
    RecordCase "安装 socat" "通过"
else
    SkipCase "安装 socat" "apk add socat 失败"
fi

docker exec "${containerName}" sh -c '
if [ -f /etc/config/openwrt-mcp ]; then
    for tool in process_trace debug_server_start debug_server_stop packet_capture package_install container_control proxy_control; do
        uci add_list openwrt-mcp.main.allow_tool="$tool" 2>/dev/null || true
    done
    uci commit openwrt-mcp 2>/dev/null || true
fi
' > /dev/null 2>&1 || true

# 3. process_trace
if [ "${hasStrace}" -eq 1 ]; then
    tracePid="$(docker exec "${containerName}" sh -c 'sh -c "while :; do cat /proc/uptime > /dev/null; sleep 1; done" > /dev/null 2>&1 & echo $!' || true)"
    if [ -n "${tracePid}" ]; then
        traceReply="$(CallTool "process_trace" "{\"processId\":${tracePid},\"seconds\":3}")"
        if IsSuccessReply "${traceReply}" "" && { ContainsText "openat" "${traceReply}" || ContainsText "read" "${traceReply}"; }; then
            RecordReply "process_trace 跟踪后台进程" "通过" "${traceReply}"
        else
            RecordReply "process_trace 跟踪后台进程" "失败" "${traceReply}"
        fi

        pid1Reply="$(CallTool "process_trace" "{\"processId\":1,\"seconds\":1}")"
        if IsErrorReply "${pid1Reply}" && { ContainsText "cannot" "${pid1Reply}" || ContainsText "protected" "${pid1Reply}" || ContainsText "denied" "${pid1Reply}"; }; then
            RecordReply "process_trace 拒绝进程 1" "通过" "${pid1Reply}"
        else
            RecordReply "process_trace 拒绝进程 1" "失败" "${pid1Reply}"
        fi

        if docker exec "${containerName}" kill -0 "${tracePid}" 2> /dev/null; then
            RecordCase "process_trace 结束后目标进程仍在运行" "通过"
        else
            RecordCase "process_trace 结束后目标进程仍在运行" "失败"
        fi
        docker exec "${containerName}" kill "${tracePid}" 2> /dev/null || true
    else
        RecordCase "process_trace 启动后台进程" "失败"
    fi
else
    SkipCase "process_trace" "strace 未安装"
fi

# 4. debug_server_start / debug_server_stop
if [ "${hasGdbserver}" -eq 1 ]; then
    dbgPid="$(docker exec "${containerName}" sh -c 'sleep 30 > /dev/null 2>&1 & echo $!' || true)"
    if [ -n "${dbgPid}" ]; then
        dbgStartReply="$(CallTool "debug_server_start" "{\"processId\":${dbgPid}}")"
        sessionId="$(ExtractJsonStringField "sessionId" "${dbgStartReply}")"
        dbgPort="$(ExtractJsonIntField "port" "${dbgStartReply}")"
        if IsSuccessReply "${dbgStartReply}" "" && [ -n "${sessionId}" ] && [ -n "${dbgPort}" ]; then
            RecordReply "debug_server_start 启动成功" "通过" "${dbgStartReply}"
        else
            RecordReply "debug_server_start 启动成功" "失败" "${dbgStartReply}"
        fi

        if [ -n "${dbgPort}" ]; then
            netstatOut="$(docker exec "${containerName}" netstat -ltn 2> /dev/null || true)"
            if ContainsText "127.0.0.1:${dbgPort}" "${netstatOut}" && ! ContainsText "0.0.0.0:${dbgPort}" "${netstatOut}"; then
                RecordCase "debug_server_start 仅监听 127.0.0.1" "通过"
            else
                echo "netstat 输出：${netstatOut}" >&2
                RecordCase "debug_server_start 仅监听 127.0.0.1" "失败"
            fi

            containerIp="$(docker exec "${containerName}" ip -4 addr show eth0 2> /dev/null | awk '/inet / {sub(/\/.*/, "", $2); print $2; exit}' || true)"
            if [ -n "${containerIp}" ]; then
                port80Ok=0
                dbgPortOk=0
                if timeout 3 bash -c "exec 3<>/dev/tcp/${containerIp}/80" 2> /dev/null; then
                    port80Ok=1
                fi
                if timeout 3 bash -c "exec 3<>/dev/tcp/${containerIp}/${dbgPort}" 2> /dev/null; then
                    dbgPortOk=1
                fi
                if [ "${port80Ok}" -eq 1 ] && [ "${dbgPortOk}" -eq 0 ]; then
                    RecordCase "debug_server_start 从其他地址连不上" "通过"
                else
                    echo "containerIp=${containerIp}, port80Ok=${port80Ok}, dbgPortOk=${dbgPortOk}" >&2
                    RecordCase "debug_server_start 从其他地址连不上" "失败"
                fi
            else
                echo "无法获取容器 eth0 IPv4 地址" >&2
                RecordCase "debug_server_start 从其他地址连不上" "失败"
            fi
        fi

        if [ -n "${sessionId}" ]; then
            dbgStopReply="$(CallTool "debug_server_stop" "{\"sessionId\":\"${sessionId}\"}")"
            if IsSuccessReply "${dbgStopReply}" ""; then
                RecordReply "debug_server_stop 停止成功" "通过" "${dbgStopReply}"
            else
                RecordReply "debug_server_stop 停止成功" "失败" "${dbgStopReply}"
            fi

            if [ -n "${dbgPort}" ]; then
                netstatAfter="$(docker exec "${containerName}" netstat -ltn 2> /dev/null || true)"
                if ! ContainsText ":${dbgPort}" "${netstatAfter}"; then
                    RecordCase "debug_server_stop 端口不再监听" "通过"
                else
                    RecordCase "debug_server_stop 端口不再监听" "失败"
                fi
            fi
        fi

        badSessionReply="$(CallTool "debug_server_stop" "{\"sessionId\":\"0000000000000000\"}")"
        if IsErrorReply "${badSessionReply}" && ContainsText "no debug session with this id" "${badSessionReply}"; then
            RecordReply "debug_server_stop 错误 sessionId 返回错误" "通过" "${badSessionReply}"
        else
            RecordReply "debug_server_stop 错误 sessionId 返回错误" "失败" "${badSessionReply}"
        fi

        docker exec "${containerName}" kill "${dbgPid}" 2> /dev/null || true
    else
        RecordCase "debug_server_start 启动后台进程" "失败"
    fi
else
    SkipCase "debug_server_start / debug_server_stop" "gdbserver 未安装"
fi

# 5. packet_capture
if [ "${hasTcpdump}" -eq 1 ]; then
    docker exec "${containerName}" sh -c 'ping -c 6 127.0.0.1 > /dev/null 2>&1 &' || true
    capReply="$(CallTool "packet_capture" "{\"interface\":\"lo\",\"seconds\":3}")"
    capPackets="$(ExtractJsonIntField "packets" "${capReply}")"
    if IsSuccessReply "${capReply}" "" && [ -n "${capPackets}" ] && [ "${capPackets}" -gt 0 ]; then
        RecordReply "packet_capture 抓包成功且 packets > 0" "通过" "${capReply}"
    else
        RecordReply "packet_capture 抓包成功且 packets > 0" "失败" "${capReply}"
    fi

    badIfReply1="$(CallTool "packet_capture" "{\"interface\":\"../x\",\"seconds\":1}")"
    if IsErrorReply "${badIfReply1}" && ContainsText "interface: invalid name" "${badIfReply1}"; then
        RecordReply "packet_capture 非法接口名 ../x 返回错误" "通过" "${badIfReply1}"
    else
        RecordReply "packet_capture 非法接口名 ../x 返回错误" "失败" "${badIfReply1}"
    fi

    badIfReply2="$(CallTool "packet_capture" "{\"interface\":\"no_such_if0\",\"seconds\":1}")"
    if IsErrorReply "${badIfReply2}" && ContainsText "interface: not found" "${badIfReply2}"; then
        RecordReply "packet_capture 不存在接口返回错误" "通过" "${badIfReply2}"
    else
        RecordReply "packet_capture 不存在接口返回错误" "失败" "${badIfReply2}"
    fi
else
    SkipCase "packet_capture" "tcpdump-mini 未安装"
fi

# 6. package_install
badPkgSpace="$(CallTool "package_install" "{\"package\":\"a b\"}")"
if IsErrorReply "${badPkgSpace}" && ContainsText "invalid package name" "${badPkgSpace}"; then
    RecordReply "package_install 包名带空格返回错误" "通过" "${badPkgSpace}"
else
    RecordReply "package_install 包名带空格返回错误" "失败" "${badPkgSpace}"
fi

badPkgDash="$(CallTool "package_install" "{\"package\":\"-tree\"}")"
if IsErrorReply "${badPkgDash}" && ContainsText "invalid package name" "${badPkgDash}"; then
    RecordReply "package_install 包名以 - 开头返回错误" "通过" "${badPkgDash}"
else
    RecordReply "package_install 包名以 - 开头返回错误" "失败" "${badPkgDash}"
fi

badPkgSelf="$(CallTool "package_install" "{\"package\":\"openwrt-mcp\"}")"
if IsErrorReply "${badPkgSelf}" && ContainsText "openwrt-mcp" "${badPkgSelf}"; then
    RecordReply "package_install 包名 openwrt-mcp 返回错误" "通过" "${badPkgSelf}"
else
    RecordReply "package_install 包名 openwrt-mcp 返回错误" "失败" "${badPkgSelf}"
fi

pkgPreview="$(CallTool "package_install" "{\"package\":\"tree\"}")"
pkgCode="$(ExtractConfirmCode "${pkgPreview}")"
if IsSuccessReply "${pkgPreview}" "" && [ -n "${pkgCode}" ]; then
    if ! docker exec "${containerName}" apk info -e tree > /dev/null 2>&1; then
        RecordCase "package_install 预览阶段未安装 tree" "通过"
    else
        RecordCase "package_install 预览阶段未安装 tree" "失败"
    fi

    pkgApply="$(CallTool "package_install" "{\"package\":\"tree\",\"confirm_code\":\"${pkgCode}\"}")"
    if IsSuccessReply "${pkgApply}" "" && docker exec "${containerName}" apk info -e tree > /dev/null 2>&1; then
        RecordReply "package_install 确认后已安装 tree" "通过" "${pkgApply}"
    else
        RecordReply "package_install 确认后已安装 tree" "失败" "${pkgApply}"
    fi

    docker exec "${containerName}" apk del tree > /dev/null 2>&1 || true
    pkgReplay="$(CallTool "package_install" "{\"package\":\"tree\",\"confirm_code\":\"${pkgCode}\"}")"
    if IsErrorReply "${pkgReplay}" && ContainsText "confirm code" "${pkgReplay}" && ! docker exec "${containerName}" apk info -e tree > /dev/null 2>&1; then
        RecordReply "package_install 重放确认码返回错误" "通过" "${pkgReplay}"
    else
        RecordReply "package_install 重放确认码返回错误" "失败" "${pkgReplay}"
    fi
elif [ "${hasNetwork}" -eq 0 ]; then
    SkipCase "package_install 安装 tree" "无网络"
else
    RecordReply "package_install 预览 tree" "失败" "${pkgPreview}"
fi

# 7. 容器工具（假 docker.sock）
if [ "${hasSocat}" -eq 1 ]; then
    docker exec "${containerName}" sh -c 'cat > /tmp/FakeDocker.sh <<'\''EOF'\''
#!/bin/sh
read -r reqLine || exit 0
reqLine=$(printf "%s" "$reqLine" | tr -d "\r")
method=${reqLine%% *}
rest=${reqLine#* }
path=${rest%% *}
while read -r headerLine; do
    headerLine=$(printf "%s" "$headerLine" | tr -d "\r")
    [ -z "$headerLine" ] && break
done
state="running"
[ -f /tmp/FakeState ] && state=$(cat /tmp/FakeState)
send_reply() {
    code="$1"
    body="$2"
    len=${#body}
    printf "HTTP/1.1 %s\r\nContent-Length: %s\r\nConnection: close\r\n\r\n%s" "$code" "$len" "$body"
}
case "$method $path" in
    "GET /containers/json"*)
        send_reply "200 OK" "[{\"Id\":\"1234567890abcdef1234567890abcdef\",\"Names\":[\"/test-box\"],\"Image\":\"alpine:latest\",\"State\":\"$state\",\"Status\":\"Up 1 minute\",\"Created\":1700000000,\"Ports\":[]}]"
        ;;
    "GET /containers/test-box/json"*|"GET /containers/1234567890ab"*"/json"*)
        isRunning="true"
        [ "$state" != "running" ] && isRunning="false"
        send_reply "200 OK" "{\"Id\":\"1234567890abcdef1234567890abcdef\",\"Name\":\"/test-box\",\"State\":{\"Status\":\"$state\",\"Running\":$isRunning}}"
        ;;
    "GET /containers/test-box/logs"*|"GET /containers/1234567890ab"*"/logs"*)
        send_reply "200 OK" "password=FakeSecretValue123 log-marker
"
        ;;
    "POST /containers/test-box/stop"*|"POST /containers/1234567890ab"*"/stop"*)
        printf "exited" > /tmp/FakeState
        send_reply "204 No Content" ""
        ;;
    "POST /containers/test-box/start"*|"POST /containers/1234567890ab"*"/start"*)
        printf "running" > /tmp/FakeState
        send_reply "204 No Content" ""
        ;;
    "POST /containers/test-box/restart"*|"POST /containers/1234567890ab"*"/restart"*)
        printf "running" > /tmp/FakeState
        send_reply "204 No Content" ""
        ;;
    *)
        send_reply "404 Not Found" "{\"message\":\"not found\"}"
        ;;
esac
EOF
chmod +x /tmp/FakeDocker.sh
printf "running" > /tmp/FakeState
rm -f /var/run/docker.sock
socat UNIX-LISTEN:/var/run/docker.sock,fork,mode=600 EXEC:/tmp/FakeDocker.sh > /dev/null 2>&1 &' || true

    sockReady=0
    for _ in 1 2 3 4 5; do
        if docker exec "${containerName}" test -S /var/run/docker.sock 2> /dev/null; then
            sockReady=1
            break
        fi
        sleep 1
    done

    if [ "${sockReady}" -eq 1 ]; then
        cListReply="$(CallTool "container_list" "{}")"
        if IsSuccessReply "${cListReply}" "test-box"; then
            RecordReply "container_list 含 test-box" "通过" "${cListReply}"
        else
            RecordReply "container_list 含 test-box" "失败" "${cListReply}"
        fi

        cLogsReply="$(CallTool "container_logs" "{\"container\":\"test-box\"}")"
        if IsSuccessReply "${cLogsReply}" "log-marker" && ! ContainsText "FakeSecretValue123" "${cLogsReply}"; then
            RecordReply "container_logs 含 log-marker 且脱敏" "通过" "${cLogsReply}"
        else
            RecordReply "container_logs 含 log-marker 且脱敏" "失败" "${cLogsReply}"
        fi

        cStopReply="$(CallTool "container_control" "{\"container\":\"test-box\",\"action\":\"stop\"}")"
        if IsSuccessReply "${cStopReply}" "" && ! ContainsText '"stateAfter":"running"' "${cStopReply}"; then
            RecordReply "container_control stop 成功" "通过" "${cStopReply}"
        else
            RecordReply "container_control stop 成功" "失败" "${cStopReply}"
        fi

        cStartReply="$(CallTool "container_control" "{\"container\":\"test-box\",\"action\":\"start\"}")"
        if IsSuccessReply "${cStartReply}" '"stateAfter":"running"'; then
            RecordReply "container_control start 成功" "通过" "${cStartReply}"
        else
            RecordReply "container_control start 成功" "失败" "${cStartReply}"
        fi

        cMissingReply="$(CallTool "container_control" "{\"container\":\"no-such-box\",\"action\":\"stop\"}")"
        if IsErrorReply "${cMissingReply}" && ContainsText "container not found" "${cMissingReply}"; then
            RecordReply "container_control 不存在容器返回错误" "通过" "${cMissingReply}"
        else
            RecordReply "container_control 不存在容器返回错误" "失败" "${cMissingReply}"
        fi

        cRemoveReply="$(CallTool "container_control" "{\"container\":\"test-box\",\"action\":\"remove\"}")"
        if IsErrorReply "${cRemoveReply}" && ContainsText "action: not one of the allowed values" "${cRemoveReply}"; then
            RecordReply "container_control remove 返回错误" "通过" "${cRemoveReply}"
        else
            RecordReply "container_control remove 返回错误" "失败" "${cRemoveReply}"
        fi
    else
        RecordCase "假 docker.sock 启动" "失败"
    fi

    docker exec "${containerName}" sh -c 'pkill -f "FakeDocker.sh" 2>/dev/null || true; rm -f /var/run/docker.sock /tmp/FakeDocker.sh /tmp/FakeState' || true
else
    SkipCase "容器工具" "socat 未安装"
fi

# 8. 代理（passwall / openclash）
docker exec "${containerName}" sh -c '
cat > /etc/config/passwall <<'\''EOF'\''
config global '\''main'\''
	option enabled '\''1'\''
EOF
cat > /etc/config/openclash <<'\''EOF'\''
config openclash '\''config'\''
	option enable '\''0'\''
EOF
cat > /etc/init.d/passwall <<'\''EOF'\''
#!/bin/sh /etc/rc.common
START=99
USE_PROCD=1
start_service() {
    local en
    en=$(uci -q get passwall.main.enabled)
    [ "$en" = "1" ] || return 0
    procd_open_instance
    procd_set_param command /bin/sleep 3600
    procd_close_instance
}
EOF
cat > /etc/init.d/openclash <<'\''EOF'\''
#!/bin/sh /etc/rc.common
START=99
USE_PROCD=1
start_service() {
    local en
    en=$(uci -q get openclash.config.enable)
    [ "$en" = "1" ] || return 0
    procd_open_instance
    procd_set_param command /bin/sleep 3601
    procd_close_instance
}
EOF
chmod +x /etc/init.d/passwall /etc/init.d/openclash
/etc/init.d/passwall start
' > /dev/null 2>&1 || true

if IsServiceRunning "passwall"; then
    RecordCase "启动 passwall 后在运行" "通过"
else
    RecordCase "启动 passwall 后在运行" "失败"
fi

proxyStatus1="$(CallTool "proxy_status" "{}")"
if IsSuccessReply "${proxyStatus1}" "passwall" && ContainsText '"runState":"running"' "${proxyStatus1}"; then
    RecordReply "proxy_status 报告 passwall 运行中" "通过" "${proxyStatus1}"
else
    RecordReply "proxy_status 报告 passwall 运行中" "失败" "${proxyStatus1}"
fi

proxyPreview="$(CallTool "proxy_control" "{\"target\":\"openclash\"}")"
proxyCode="$(ExtractConfirmCode "${proxyPreview}")"
if IsSuccessReply "${proxyPreview}" "" && [ -n "${proxyCode}" ]; then
    RecordReply "proxy_control 预览返回确认码" "通过" "${proxyPreview}"
else
    RecordReply "proxy_control 预览返回确认码" "失败" "${proxyPreview}"
fi

if [ -n "${proxyCode}" ]; then
    proxyApply="$(CallTool "proxy_control" "{\"target\":\"openclash\",\"confirm_code\":\"${proxyCode}\"}")"
    pwVal="$(docker exec "${containerName}" uci -q get passwall.main.enabled 2> /dev/null || true)"
    ocVal="$(docker exec "${containerName}" uci -q get openclash.config.enable 2> /dev/null || true)"
    if IsSuccessReply "${proxyApply}" '"outcome":"completed"' && [ "${pwVal}" = "0" ] && [ "${ocVal}" = "1" ] && IsServiceRunning "openclash" && ! IsServiceRunning "passwall"; then
        RecordReply "proxy_control 切换到 openclash 成功" "通过" "${proxyApply}"
    else
        RecordReply "proxy_control 切换到 openclash 成功" "失败" "${proxyApply}"
    fi

    docker exec "${containerName}" /etc/init.d/openclash stop > /dev/null 2>&1 || true
    proxyReplay="$(CallTool "proxy_control" "{\"target\":\"openclash\",\"confirm_code\":\"${proxyCode}\"}")"
    if IsErrorReply "${proxyReplay}" && ContainsText "invalid or expired confirm code" "${proxyReplay}" && ! IsServiceRunning "openclash"; then
        RecordReply "proxy_control 用过的确认码不能再用" "通过" "${proxyReplay}"
    else
        RecordReply "proxy_control 用过的确认码不能再用" "失败" "${proxyReplay}"
    fi
    docker exec "${containerName}" /etc/init.d/openclash start > /dev/null 2>&1 || true
fi

# 失败切回
docker exec "${containerName}" sh -c 'cat > /etc/init.d/passwall <<'\''EOF'\''
#!/bin/sh /etc/rc.common
START=99
USE_PROCD=1
start_service() {
    return 1
}
exit 1
EOF
chmod +x /etc/init.d/passwall' > /dev/null 2>&1 || true

failPreview="$(CallTool "proxy_control" "{\"target\":\"passwall\"}")"
failCode="$(ExtractConfirmCode "${failPreview}")"
if [ -n "${failCode}" ]; then
    failApply="$(CallTool "proxy_control" "{\"target\":\"passwall\",\"confirm_code\":\"${failCode}\"}")"
    pwValAfter="$(docker exec "${containerName}" uci -q get passwall.main.enabled 2> /dev/null || true)"
    ocValAfter="$(docker exec "${containerName}" uci -q get openclash.config.enable 2> /dev/null || true)"
    if IsSuccessReply "${failApply}" '"outcome":"restored"' && [ "${pwValAfter}" = "0" ] && [ "${ocValAfter}" = "1" ] && IsServiceRunning "openclash"; then
        RecordReply "proxy_control 失败自动切回 openclash" "通过" "${failApply}"
    else
        RecordReply "proxy_control 失败自动切回 openclash" "失败" "${failApply}"
    fi
else
    RecordReply "proxy_control 失败切回获取确认码" "失败" "${failPreview}"
fi

offPreview="$(CallTool "proxy_control" "{\"target\":\"off\"}")"
offCode="$(ExtractConfirmCode "${offPreview}")"
if [ -n "${offCode}" ]; then
    offApply="$(CallTool "proxy_control" "{\"target\":\"off\",\"confirm_code\":\"${offCode}\"}")"
    pwValOff="$(docker exec "${containerName}" uci -q get passwall.main.enabled 2> /dev/null || true)"
    ocValOff="$(docker exec "${containerName}" uci -q get openclash.config.enable 2> /dev/null || true)"
    if IsSuccessReply "${offApply}" '"outcome":"completed"' && [ "${pwValOff}" = "0" ] && [ "${ocValOff}" = "0" ] && ! IsServiceRunning "passwall" && ! IsServiceRunning "openclash"; then
        RecordReply "proxy_control off 全部停止" "通过" "${offApply}"
    else
        RecordReply "proxy_control off 全部停止" "失败" "${offApply}"
    fi
else
    RecordReply "proxy_control off 获取确认码" "失败" "${offPreview}"
fi

docker exec "${containerName}" sh -c '/etc/init.d/passwall stop 2>/dev/null || true; /etc/init.d/openclash stop 2>/dev/null || true; rm -f /etc/init.d/passwall /etc/init.d/openclash /etc/config/passwall /etc/config/openclash' > /dev/null 2>&1 || true

# 9. crash_list / traffic_stats / multiwan_status / ddns_status
crashReply="$(CallTool "crash_list" "{}")"
if IsSuccessReply "${crashReply}" ""; then
    RecordReply "crash_list 成功" "通过" "${crashReply}"
else
    RecordReply "crash_list 成功" "失败" "${crashReply}"
fi

if docker exec "${containerName}" sh -c 'apk add nlbwmon' > /dev/null 2>&1; then
    if docker exec "${containerName}" nlbw -c json > /dev/null 2>&1; then
        tsReply="$(CallTool "traffic_stats" "{}")"
        if IsSuccessReply "${tsReply}" ""; then
            RecordReply "traffic_stats 成功" "通过" "${tsReply}"
        else
            RecordReply "traffic_stats 成功" "失败" "${tsReply}"
        fi
    else
        SkipCase "traffic_stats" "容器没有网络管理权限，nlbwmon 不能运行"
    fi
else
    SkipCase "traffic_stats" "nlbwmon 安装失败"
fi

if docker exec "${containerName}" sh -c 'apk add mwan3' > /dev/null 2>&1; then
    mwReply="$(CallTool "multiwan_status" "{}")"
    if IsSuccessReply "${mwReply}" ""; then
        RecordReply "multiwan_status 成功" "通过" "${mwReply}"
    else
        RecordReply "multiwan_status 成功" "失败" "${mwReply}"
    fi
else
    SkipCase "multiwan_status" "mwan3 安装失败"
fi

if docker exec "${containerName}" sh -c 'apk add ddns-scripts' > /dev/null 2>&1; then
    ddnsReply="$(CallTool "ddns_status" "{}")"
    if IsSuccessReply "${ddnsReply}" ""; then
        RecordReply "ddns_status 成功" "通过" "${ddnsReply}"
    else
        RecordReply "ddns_status 成功" "失败" "${ddnsReply}"
    fi
else
    SkipCase "ddns_status" "ddns-scripts 安装失败"
fi

# 10. wireless_status / wireless_config
if ! ContainsText '"name":"wireless_config"' "${initialListReply}"; then
    RecordReply "没有 /etc/config/wireless 时不含 wireless_config" "通过" "${initialListReply}"
else
    RecordReply "没有 /etc/config/wireless 时不含 wireless_config" "失败" "${initialListReply}"
fi
SkipCase "wireless_config 实际修改" "容器没有无线硬件"

# 11. 全局脱敏检查
if [ ! -s "${allRepliesFile}" ] || grep -q "FakeSecretValue123" "${allRepliesFile}"; then
    RecordCase "全部回复非空且不含 FakeSecretValue123" "失败"
else
    RecordCase "全部回复非空且不含 FakeSecretValue123" "通过"
fi

echo "通过 ${passCount}，失败 ${failCount}，没有实测 ${skipCount}"
if [ "${failCount}" -eq 0 ]; then
    exit 0
fi
exit 1
