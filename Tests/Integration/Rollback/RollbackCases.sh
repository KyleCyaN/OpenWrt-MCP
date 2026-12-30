#!/usr/bin/env bash
# UCI 确认码与自动回滚集成测试：通过 docker exec -i 运行 openwrt-mcp stdio，验证确认、重放拒绝、超时回滚与主动回滚。
# SPDX-License-Identifier: GPL-3.0-only
# 用法：bash Tests/Integration/Rollback/RollbackCases.sh --container 容器名

set -euo pipefail

modernVersion="2026-07-28"

containerName=""
passCount=0
failCount=0
allRepliesFile="$(mktemp)"
trap 'rm -f "${allRepliesFile}"' EXIT

# 打印用法
PrintUsage() {
    cat >&2 <<'EOF'
用法：bash Tests/Integration/Rollback/RollbackCases.sh --container 容器名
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

# 从回复中提取 handle（不依赖 jq）
ExtractHandle() {
    local reply="$1"
    printf '%s' "${reply}" \
        | sed -n 's/.*"handle"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
        | grep -oE '^[0-9a-f]{16}$' \
        | head -n 1 || true
}

# 读取测试配置当前值
ReadRollbackValue() {
    docker exec "${containerName}" uci -q get rollbacktest.one.value 2> /dev/null || true
}

# 构造 uci_apply 请求参数
MakeApplyArgs() {
    local newValue="$1"
    local confirmCode="$2"
    if [ -n "${confirmCode}" ]; then
        printf '{"changes":[{"action":"set","config":"rollbacktest","section":"one","option":"value","value":"%s"}],"rollback_seconds":30,"confirm_code":"%s"}' \
            "${newValue}" "${confirmCode}"
    else
        printf '{"changes":[{"action":"set","config":"rollbacktest","section":"one","option":"value","value":"%s"}],"rollback_seconds":30}' \
            "${newValue}"
    fi
}

# 准备：允许 uci_apply 和 uci_confirm；建立 /etc/config/rollbacktest
docker exec "${containerName}" sh -c "
    uci add_list openwrt-mcp.main.allow_tool=uci_apply
    uci add_list openwrt-mcp.main.allow_tool=uci_confirm
    uci commit openwrt-mcp
    cat > /etc/config/rollbacktest <<'EOF'
config item 'one'
	option value 'old'
EOF
"

# 1. 第一次调用 uci_apply 把 value 改成 new：返回确认码，配置仍为 old
previewReply1="$(CallTool "uci_apply" "$(MakeApplyArgs "new" "")")"
confirmCode1="$(ExtractConfirmCode "${previewReply1}")"
if IsSuccessReply "${previewReply1}" "" && [ -n "${confirmCode1}" ] && [ "$(ReadRollbackValue)" = "old" ]; then
    RecordCase "首次 uci_apply 返回确认码且配置仍为 old" "通过"
else
    echo "首次 uci_apply 失败：${previewReply1:0:500}" >&2
    RecordCase "首次 uci_apply 返回确认码且配置仍为 old" "失败"
fi

# 2. 用不同的值加这个确认码：错误，配置仍为 old
if [ -z "${confirmCode1}" ]; then
    RecordCase "不同改动使用原确认码被拒绝且配置仍为 old" "失败"
else
    mismatchReply="$(CallTool "uci_apply" "$(MakeApplyArgs "other" "${confirmCode1}")")"
    if IsErrorReply "${mismatchReply}" && [ "$(ReadRollbackValue)" = "old" ]; then
        RecordCase "不同改动使用原确认码被拒绝且配置仍为 old" "通过"
    else
        echo "期望拒绝不同改动：${mismatchReply:0:500}" >&2
        RecordCase "不同改动使用原确认码被拒绝且配置仍为 old" "失败"
    fi
fi

# 3. 重新取确认码再确认：配置变成 new，返回 handle；同一个确认码再用一次：错误
previewReply2="$(CallTool "uci_apply" "$(MakeApplyArgs "new" "")")"
confirmCode2="$(ExtractConfirmCode "${previewReply2}")"
applyReply2="$(CallTool "uci_apply" "$(MakeApplyArgs "new" "${confirmCode2}")")"
handle1="$(ExtractHandle "${applyReply2}")"
step3BecameNew="0"
if IsSuccessReply "${applyReply2}" "" && [ -n "${handle1}" ] && [ "$(ReadRollbackValue)" = "new" ]; then
    step3BecameNew="1"
    RecordCase "重新取确认码并应用成功，配置变为 new 且返回 handle" "通过"
else
    echo "重新应用失败：${applyReply2:0:500}" >&2
    RecordCase "重新取确认码并应用成功，配置变为 new 且返回 handle" "失败"
fi

if [ -z "${confirmCode2}" ]; then
    RecordCase "同一个确认码重放被拒绝且配置仍为 new" "失败"
else
    replayReply="$(CallTool "uci_apply" "$(MakeApplyArgs "new" "${confirmCode2}")")"
    if IsErrorReply "${replayReply}" && [ "$(ReadRollbackValue)" = "new" ]; then
        RecordCase "同一个确认码重放被拒绝且配置仍为 new" "通过"
    else
        echo "确认码重放未被拒绝或配置变化：${replayReply:0:500}" >&2
        RecordCase "同一个确认码重放被拒绝且配置仍为 new" "失败"
    fi
fi

# 4. 不确认，每 2 秒轮询一次，最多 60 秒：配置恢复为 old，再等 6 秒让回滚状态过期
waitedRollback=0
while [ "${waitedRollback}" -lt 60 ]; do
    if [ "$(ReadRollbackValue)" = "old" ]; then
        break
    fi
    sleep 2
    waitedRollback=$((waitedRollback + 2))
done
if [ "${step3BecameNew}" = "1" ] && [ "$(ReadRollbackValue)" = "old" ]; then
    RecordCase "未确认超时后配置自动恢复为 old" "通过"
else
    echo "超时后配置未恢复，当前值：$(ReadRollbackValue)" >&2
    RecordCase "未确认超时后配置自动恢复为 old" "失败"
fi
sleep 6

# 5. 再做一次并用 uci_confirm 确认，等 40 秒：仍为 new
previewReply3="$(CallTool "uci_apply" "$(MakeApplyArgs "new" "")")"
confirmCode3="$(ExtractConfirmCode "${previewReply3}")"
applyReply3="$(CallTool "uci_apply" "$(MakeApplyArgs "new" "${confirmCode3}")")"
handle2="$(ExtractHandle "${applyReply3}")"
confirmReply="$(CallTool "uci_confirm" "{\"handle\":\"${handle2}\",\"action\":\"confirm\"}")"
sleep 40
if IsSuccessReply "${confirmReply}" "" && [ "$(ReadRollbackValue)" = "new" ]; then
    RecordCase "uci_confirm 确认后等待 40 秒配置仍为 new" "通过"
else
    echo "确认后保持失败，confirmReply=${confirmReply:0:300}，当前值=$(ReadRollbackValue)" >&2
    RecordCase "uci_confirm 确认后等待 40 秒配置仍为 new" "失败"
fi

# 6. 再做一次改成 third，确认已变为 third 后用 uci_confirm 的 action rollback：立刻恢复为 new
previewReply4="$(CallTool "uci_apply" "$(MakeApplyArgs "third" "")")"
confirmCode4="$(ExtractConfirmCode "${previewReply4}")"
applyReply4="$(CallTool "uci_apply" "$(MakeApplyArgs "third" "${confirmCode4}")")"
handle3="$(ExtractHandle "${applyReply4}")"
if [ "$(ReadRollbackValue)" != "third" ]; then
    echo "主动回滚前配置未变为 third，当前值=$(ReadRollbackValue)" >&2
    RecordCase "uci_confirm rollback 立刻恢复为 new" "失败"
else
    rollbackReply="$(CallTool "uci_confirm" "{\"handle\":\"${handle3}\",\"action\":\"rollback\"}")"
    if IsSuccessReply "${rollbackReply}" "" && [ "$(ReadRollbackValue)" = "new" ]; then
        RecordCase "uci_confirm rollback 立刻恢复为 new" "通过"
    else
        echo "主动回滚失败，rollbackReply=${rollbackReply:0:300}，当前值=$(ReadRollbackValue)" >&2
        RecordCase "uci_confirm rollback 立刻恢复为 new" "失败"
    fi
fi

# 7. /etc/openwrt-mcp/snapshots 下有快照，权限只有 root 可读
snapshotPermOk="$(docker exec "${containerName}" sh -c '
    dir="/etc/openwrt-mcp/snapshots"
    [ -d "${dir}" ] || exit 1
    ls -lnR "${dir}" | awk '\''
        /^[d-]/ {
            seen = 1
            if (substr($1, 1, 1) == "-") files++
            if (substr($1, 5, 6) != "------" || $3 != "0") bad = 1
        }
        END { exit !(seen && files > 0 && !bad) }
    '\''
' && echo "ok" || echo "fail")"
if [ "${snapshotPermOk}" = "ok" ]; then
    RecordCase "snapshots 目录存在快照且仅 root 可读" "通过"
else
    RecordCase "snapshots 目录存在快照且仅 root 可读" "失败"
fi

echo "通过 ${passCount}，失败 ${failCount}"
if [ "${failCount}" -gt 0 ]; then
    exit 1
fi
exit 0
