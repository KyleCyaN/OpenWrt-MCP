#!/usr/bin/env bash
# 重新导出设备端工具清单，新增或修改工具后运行。
# SPDX-License-Identifier: GPL-3.0-only
# 用法：bash Scripts/UpdateDeviceTools.sh 构建目录

set -euo pipefail

if [ "$#" -ne 1 ] || [ ! -x "$1/Tests/ExportCatalog" ]; then
    echo "Usage: bash Scripts/UpdateDeviceTools.sh <build-dir>" >&2
    exit 64
fi

scriptDir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repoRoot="$(cd "${scriptDir}/.." && pwd)"

mkdir -p "${repoRoot}/Desktop/Catalog"
tmpFile="${repoRoot}/Desktop/Catalog/DeviceTools.json.new"

if "$1/Tests/ExportCatalog" > "$tmpFile"; then
    mv "$tmpFile" "${repoRoot}/Desktop/Catalog/DeviceTools.json"
else
    rm -f "$tmpFile"
    exit 1
fi
