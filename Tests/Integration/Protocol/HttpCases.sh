#!/usr/bin/env bash
# HTTP 用例：在已安装软件包的官方 x86_64 rootfs 容器里测试 HTTP 服务的鉴权、协议与限速。
# SPDX-License-Identifier: GPL-3.0-only
# 用法：bash Tests/Integration/Protocol/HttpCases.sh --container 容器名
# 令牌只放在 shell 变量和 0600 的临时头文件里，不输出到终端与日志；本脚本不使用 set -x。

set -euo pipefail

servicePort="8765"
servicePortHex="223D"
basePath="/mcp"
modernVersion="2026-07-28"
legacyVersion="2025-11-25"

containerName=""
headerDirectory=""
tokenValue=""
passCount=0
failCount=0

# 打印用法
PrintUsage() {
    cat >&2 <<'EOF'
用法：bash Tests/Integration/Protocol/HttpCases.sh --container 容器名
  --container 容器名  已安装并启用服务的官方 x86_64 rootfs 容器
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

# 检查依赖命令
for requiredCommand in docker curl; do
    if ! command -v "${requiredCommand}" > /dev/null 2>&1; then
        echo "缺少依赖命令：${requiredCommand}" >&2
        exit 69
    fi
done

headerDirectory="$(mktemp -d)"
# 清理 0600 的临时头文件与令牌
Cleanup() {
    rm -rf "${headerDirectory}"
}
trap Cleanup EXIT

printf 'Authorization: Bearer %s\n' "0000000000000000000000000000000000000000000000000000000000000000" > "${headerDirectory}/Wrong"
chmod 600 "${headerDirectory}/Wrong"

# 输出一条用例结果，不输出令牌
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

# 检查返回结果是否全部符合期望
IsSatisfied() {
    local caseName="$1"
    shift
    local item
    for item in "$@"; do
        if [ "${item}" != "1" ]; then
            RecordCase "${caseName}" "失败"
            echo "  状态码 ${responseStatus}" >&2
            return 0
        fi
    done
    RecordCase "${caseName}" "通过"
    return 0
}

# 把令牌写入 0600 的临时授权头文件；令牌不经过参数列表
WriteTokenHeader() {
    umask 077
    {
        printf 'Authorization: Bearer '
        printf '%s' "${tokenValue}"
        printf '\n'
    } > "${headerDirectory}/Authorization"
    chmod 600 "${headerDirectory}/Authorization"
}

# 容器内的地址
containerAddress="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${containerName}" | tr -d '\r')"
if [ -z "${containerAddress}" ]; then
    echo "无法取得容器地址：${containerName}" >&2
    exit 1
fi
baseUrl="http://${containerAddress}:${servicePort}${basePath}"

# 新版请求的正文：_meta 完整；参数依次是 id、方法名、方法名之后的 params 成员文本
MakeModernBody() {
    local requestId="$1"
    local requestMethod="$2"
    local requestParams="$3"
    printf '{"jsonrpc":"2.0","id":%s,"method":"%s","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"%s","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"integration-test","version":"1.0.0"}}%s}}' \
        "${requestId}" "${requestMethod}" "${modernVersion}" "${requestParams}"
}

# 新版请求的头文件：授权头来自 0600 的临时头文件；第二个参数是 Mcp-Name 的值，空表示不写
WriteModernHeaderFile() {
    local requestMethod="$1"
    local requestTool="$2"
    umask 077
    head -n 1 "${headerDirectory}/Authorization" > "${headerDirectory}/modern.headers"
    {
        printf 'Content-Type: application/json\n'
        printf 'MCP-Protocol-Version: %s\n' "${modernVersion}"
        printf 'Mcp-Method: %s\n' "${requestMethod}"
        if [ -n "${requestTool}" ]; then
            printf 'Mcp-Name: %s\n' "${requestTool}"
        fi
    } >> "${headerDirectory}/modern.headers"
    chmod 600 "${headerDirectory}/modern.headers"
}

# 发送一个带额外 curl 参数的 HTTP 请求；responseBody 不含最后的状态码行，responseStatus 是状态码
SendRequest() {
    local requestMethod="$1"
    local requestPath="$2"
    local contentType="$3"
    local requestData="$4"
    shift 4
    local rawResponse=""
    responseStatus="000"
    rawResponse="$(printf '%s' "${requestData}" | curl -s -S -o - -w '\n%{http_code}' \
        -X "${requestMethod}" \
        --data-binary @- \
        -H "Content-Type: ${contentType}" \
        -H "MCP-Protocol-Version: ${modernVersion}" \
        "$@" \
        "http://${containerAddress}:${servicePort}${requestPath}" 2> /dev/null || true)"
    responseStatus="${rawResponse##*$'\n'}"
    responseBody="${rawResponse%$'\n'*}"
}

# 发送一个新版请求；参数依次是 Mcp-Method、Mcp-Name（空表示不写）、方法名之后的 params 成员文本
SendModernRequest() {
    local requestMethod="$1"
    local requestTool="$2"
    local requestParams="$3"
    local requestBody=""
    requestBody="$(MakeModernBody 1 "${requestMethod}" "${requestParams}")"
    WriteModernHeaderFile "${requestMethod}" "${requestTool}"
    local rawResponse=""
    responseStatus="000"
    rawResponse="$(printf '%s' "${requestBody}" | curl -s -S -o - -w '\n%{http_code}' \
        -X POST --data-binary @- -H "@${headerDirectory}/modern.headers" \
        "${baseUrl}" 2> /dev/null || true)"
    responseStatus="${rawResponse##*$'\n'}"
    responseBody="${rawResponse%$'\n'*}"
}

# 发送一个旧版请求；responseBody 不含最后的状态码行，responseStatus 是状态码
SendLegacyRequest() {
    local requestData="$1"
    local rawResponse=""
    responseStatus="000"
    rawResponse="$(printf '%s' "${requestData}" | curl -s -S -o - -w '\n%{http_code}' \
        -X POST --data-binary @- \
        -H "@${headerDirectory}/Authorization" \
        -H "Content-Type: application/json" \
        -H "MCP-Protocol-Version: ${legacyVersion}" \
        "${baseUrl}" 2> /dev/null || true)"
    responseStatus="${rawResponse##*$'\n'}"
    responseBody="${rawResponse%$'\n'*}"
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

# 容器的 8765 端口是否打开
PortIsOpen() {
    if docker exec "${containerName}" sh -c "grep -q ':${servicePortHex} [0-9A-F]*:[0-9A-F]* 0A ' /proc/net/tcp" > /dev/null 2>&1; then
        return 0
    fi
    return 1
}

# 把服务的监听地址设为容器地址并启用
EnableService() {
    docker exec "${containerName}" sh -c "uci set openwrt-mcp.main.bind_address='${containerAddress}' && uci set openwrt-mcp.main.enabled='1' && uci commit openwrt-mcp" > /dev/null
}

# 等待端口打开，最多 10 秒
WaitPortOpen() {
    local waitedSeconds=0
    while [ "${waitedSeconds}" -lt 10 ]; do
        if PortIsOpen; then
            return 0
        fi
        sleep 1
        waitedSeconds=$((waitedSeconds + 1))
    done
    return 1
}

# 等待端口关闭，最多 10 秒
WaitPortClosed() {
    local waitedSeconds=0
    while [ "${waitedSeconds}" -lt 10 ]; do
        if ! PortIsOpen; then
            return 0
        fi
        sleep 1
        waitedSeconds=$((waitedSeconds + 1))
    done
    return 1
}

# 1) 准备：设置配置、生成令牌、重启服务并等待端口打开
EnableService
tokenOutput="$(docker exec -t -e LD_PRELOAD= "${containerName}" openwrt-mcp token 2> /dev/null | tr -d '\r' || true)"
tokenValue="$(printf '%s\n' "${tokenOutput}" | grep -E "^[0-9a-f]{64}$" | head -n 1 || true)"
if [ -z "${tokenValue}" ]; then
    echo "生成令牌失败" >&2
    exit 1
fi
WriteTokenHeader
docker exec "${containerName}" /etc/init.d/openwrt-mcp restart > /dev/null 2>&1 || true
if ! WaitPortOpen; then
    echo "服务没有在 10 秒内监听 ${servicePort} 端口" >&2
    exit 1
fi
# 写明服务进程是否加载了测试用的 getrandom 替换库
if docker exec -e LD_PRELOAD= "${containerName}" sh -c 'grep -q GetRandomShim "/proc/$(pidof openwrt-mcp | cut -d " " -f 1)/maps"' > /dev/null 2>&1; then
    echo "说明：procd 启动的 openwrt-mcp 服务继承了测试用的 getrandom 替换库"
else
    echo "说明：procd 启动的 openwrt-mcp 服务没有加载 getrandom 替换库"
fi

# 2) 访问控制与基本拒绝
SendRequest POST "${basePath}" "application/json" '{}'
IsSatisfied "没有令牌返回 401" "$([ "${responseStatus}" = "401" ] && echo 1 || echo 0)"

SendRequest POST "${basePath}" "application/json" '{}' -H "@${headerDirectory}/Wrong"
IsSatisfied "错误令牌返回 401" "$([ "${responseStatus}" = "401" ] && echo 1 || echo 0)"

SendRequest POST "${basePath}" "application/json" '{}' -H "@${headerDirectory}/Authorization" -H "Origin: http://evil.example"
IsSatisfied "错误 Origin 返回 403" "$([ "${responseStatus}" = "403" ] && echo 1 || echo 0)"

SendRequest POST "${basePath}" "application/json" '{}' -H "@${headerDirectory}/Authorization" -H "Host: evil.example"
IsSatisfied "Host 为 evil.example 返回 403" "$([ "${responseStatus}" = "403" ] && echo 1 || echo 0)"

SendRequest GET "${basePath}" "application/json" '' -H "@${headerDirectory}/Authorization"
IsSatisfied "GET 返回 405" "$([ "${responseStatus}" = "405" ] && echo 1 || echo 0)"

SendRequest POST "/other" "application/json" '{}' -H "@${headerDirectory}/Authorization"
IsSatisfied "/other 返回 404" "$([ "${responseStatus}" = "404" ] && echo 1 || echo 0)"

SendRequest POST "${basePath}" "text/plain" '{}' -H "@${headerDirectory}/Authorization"
IsSatisfied "Content-Type 为 text/plain 返回 415" "$([ "${responseStatus}" = "415" ] && echo 1 || echo 0)"

# 3) 新版协议
SendModernRequest "server/discover" '' ''
discoverStatus="${responseStatus}"
discoverBody="${responseBody}"
IsSatisfied "新版 server/discover 返回 200 且含 supportedVersions" \
    "$([ "${discoverStatus}" = "200" ] && echo 1 || echo 0)" \
    "$(ContainsText '"supportedVersions"' "${discoverBody}" && echo 1 || echo 0)"

SendModernRequest "tools/list" '' ''
toolsListStatus="${responseStatus}"
toolsListBody="${responseBody}"
IsSatisfied "新版 tools/list 含 system_info" \
    "$([ "${toolsListStatus}" = "200" ] && echo 1 || echo 0)" \
    "$(ContainsText '"system_info"' "${toolsListBody}" && echo 1 || echo 0)"

SendModernRequest "tools/call" "system_info" ',"name":"system_info","arguments":{}'
toolCallStatus="${responseStatus}"
toolCallBody="${responseBody}"
IsSatisfied "新版 tools/call system_info 返回 200 且含架构与包管理器" \
    "$([ "${toolCallStatus}" = "200" ] && echo 1 || echo 0)" \
    "$(ContainsText '"packageArch":"x86_64"' "${toolCallBody}" && echo 1 || echo 0)" \
    "$(ContainsText '"packageManager":"apk"' "${toolCallBody}" && echo 1 || echo 0)"

docker exec "${containerName}" logger -t zhcase 'HTTP中文标记😀内容'
sleep 1
SendModernRequest "tools/call" "log_read" ',"name":"log_read","arguments":{"keyword":"HTTP中文标记😀"}'
zhStatus="${responseStatus}"
zhBody="${responseBody}"
IsSatisfied "HTTP 请求里的中文和 emoji 能正常处理" \
    "$([ "${zhStatus}" = "200" ] && echo 1 || echo 0)" \
    "$(ContainsText '"isError":false' "${zhBody}" && echo 1 || echo 0)" \
    "$(ContainsText 'HTTP中文标记😀内容' "${zhBody}" && echo 1 || echo 0)"

badByte="$(printf '\xff')"
SendModernRequest "tools/call" "log_read" ',"name":"log_read","arguments":{"keyword":"中'"${badByte}"'"}'
badStatus="${responseStatus}"
badBody="${responseBody}"
IsSatisfied "HTTP 请求里的非法 UTF-8 被拒绝" \
    "$([ "${badStatus}" = "400" ] && echo 1 || echo 0)" \
    "$(ContainsText '-32700' "${badBody}" && echo 1 || echo 0)"

# 4) 新版 Mcp-Method 与正文不一致
WriteModernHeaderFile "server/discover" ''
mismatchText="$(MakeModernBody 1 "tools/list" '')"
mismatchResponse="$(printf '%s' "${mismatchText}" | curl -s -S -o - -w '\n%{http_code}' \
    -X POST --data-binary @- -H "@${headerDirectory}/modern.headers" \
    "${baseUrl}" 2> /dev/null || true)"
responseStatus="${mismatchResponse##*$'\n'}"
responseBody="${mismatchResponse%$'\n'*}"
IsSatisfied "新版 Mcp-Method 与正文不一致返回 400 且含 -32020" \
    "$([ "${responseStatus}" = "400" ] && echo 1 || echo 0)" \
    "$(ContainsText '-32020' "${responseBody}" && echo 1 || echo 0)"

# 5) 旧版协议
initializeBody='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"integration-test","version":"1.0.0"}}}'
SendLegacyRequest "${initializeBody}"
initializeStatus="${responseStatus}"
initializeBodyText="${responseBody}"
IsSatisfied "旧版 initialize 返回 200 且协议版本为 2025-11-25" \
    "$([ "${initializeStatus}" = "200" ] && echo 1 || echo 0)" \
    "$(ContainsText '"protocolVersion":"2025-11-25"' "${initializeBodyText}" && echo 1 || echo 0)"

initializedBody='{"jsonrpc":"2.0","method":"notifications/initialized"}'
SendLegacyRequest "${initializedBody}"
initializedStatus="${responseStatus}"
initializedText="${responseBody}"
IsSatisfied "旧版 notifications/initialized 返回 202 且正文为空" \
    "$([ "${initializedStatus}" = "202" ] && echo 1 || echo 0)" \
    "$([ -z "${initializedText}" ] && echo 1 || echo 0)"

legacyCallBody='{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"system_info","arguments":{}}}'
SendLegacyRequest "${legacyCallBody}"
legacyCallStatus="${responseStatus}"
legacyCallText="${responseBody}"
IsSatisfied "旧版 tools/call system_info 成功" \
    "$([ "${legacyCallStatus}" = "200" ] && echo 1 || echo 0)" \
    "$(ContainsText '"packageArch":"x86_64"' "${legacyCallText}" && echo 1 || echo 0)"

# 6) 未知工具与审计日志
SendModernRequest "tools/call" "no_such_tool" ',"name":"no_such_tool","arguments":{}'
unknownStatus="${responseStatus}"
unknownBody="${responseBody}"
IsSatisfied "未知工具返回 -32602" \
    "$([ "${unknownStatus}" = "200" ] && echo 1 || echo 0)" \
    "$(ContainsText '-32602' "${unknownBody}" && echo 1 || echo 0)"

umask 077
printf '%s\n' "${tokenValue}" > "${headerDirectory}/token"
chmod 600 "${headerDirectory}/token"
logText="$(docker exec "${containerName}" logread 2> /dev/null | tr -d '\r' || true)"
auditFound="$(printf '%s\n' "${logText}" | grep -c -F 'tool=system_info' || true)"
tokenFound="$(printf '%s\n' "${logText}" | grep -c -F -f "${headerDirectory}/token" || true)"
rm -f "${headerDirectory}/token"
IsSatisfied "审计日志有 tool=system_info 且不含令牌" \
    "$([ "${auditFound:-0}" -gt 0 ] && echo 1 || echo 0)" \
    "$([ "${tokenFound:-0}" = "0" ] && echo 1 || echo 0)"

# 7) 停用服务后端口关闭
docker exec "${containerName}" sh -c "uci set openwrt-mcp.main.enabled='0' && uci commit openwrt-mcp" > /dev/null
docker exec "${containerName}" ubus call service event '{"type":"config.change","data":{"package":"openwrt-mcp"}}' > /dev/null 2>&1 || true
if WaitPortClosed; then
    RecordCase "enabled 为 0 后 8765 端口关闭" "通过"
else
    RecordCase "enabled 为 0 后 8765 端口关闭" "失败"
fi

# 8) 重新启用后连续 10 次错误令牌，正确令牌得到 429
EnableService
docker exec "${containerName}" /etc/init.d/openwrt-mcp restart > /dev/null 2>&1 || true
if ! WaitPortOpen; then
    RecordCase "连续错误令牌后正确令牌返回 429" "失败"
else
    blockerIndex=0
    while [ "${blockerIndex}" -lt 10 ]; do
        SendRequest POST "${basePath}" "application/json" '{}' -H "@${headerDirectory}/Wrong"
        blockerIndex=$((blockerIndex + 1))
    done
    sleep 1
    SendRequest POST "${basePath}" "application/json" '{}' -H "@${headerDirectory}/Authorization"
    IsSatisfied "连续错误令牌后正确令牌返回 429" "$([ "${responseStatus}" = "429" ] && echo 1 || echo 0)"
fi

echo "HTTP 用例：通过 ${passCount}，失败 ${failCount}，总数 $((passCount + failCount))"
if [ "${failCount}" -gt 0 ]; then
    exit 1
fi
exit 0
