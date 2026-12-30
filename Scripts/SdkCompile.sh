#!/usr/bin/env bash
# 在官方 SDK 容器里编译软件包：复制 json-c 软件包目录、链接仓库、写配置并编译。
# SPDX-License-Identifier: GPL-3.0-only
# 用法：在 workdir /builder 下以 buildbot 用户运行，packageFormat=apk|ipk，buildTests=0|1。
# 挂载：/source 为仓库（只读），/jsonc 为 libjson-c 软件包目录（只读），
#       /builder/dl 为共享下载目录，/output 为输出目录。

set -euo pipefail

packageFormat="${packageFormat:-apk}"
buildTests="${buildTests:-0}"

if [ "${packageFormat}" != "apk" ] && [ "${packageFormat}" != "ipk" ]; then
    echo "packageFormat 必须是 apk 或 ipk：${packageFormat}" >&2
    exit 64
fi
if [ "${buildTests}" != "0" ] && [ "${buildTests}" != "1" ]; then
    echo "buildTests 必须是 0 或 1：${buildTests}" >&2
    exit 64
fi

outputDir="/output"
mkdir -p "${outputDir}"

# 1) 准备软件包目录
rm -rf package/libjson-c package/openwrt-mcp
cp -r /jsonc package/libjson-c
ln -s /source package/openwrt-mcp

# 2) 写 .config 并执行 defconfig
cat > .config <<'EOF'
CONFIG_ALL=n
CONFIG_ALL_KMODS=n
CONFIG_ALL_NONSHARED=n
CONFIG_SIGNED_PACKAGES=n
CONFIG_PACKAGE_openwrt-mcp=m
EOF
make defconfig > "${outputDir}/defconfig.log" 2>&1 || true
if ! grep -qx 'CONFIG_PACKAGE_openwrt-mcp=m' .config; then
    echo "defconfig 后 .config 里没有 CONFIG_PACKAGE_openwrt-mcp=m" >&2
    tail -n 60 "${outputDir}/defconfig.log" >&2 || true
    exit 1
fi

# 3) 编译软件包；ipk 时在命令行传空的 CONFIG_USE_APK，写在 .config 里不起作用
buildArguments=("package/OpenWrtMcp/compile" "V=s" "-j$(nproc)")
if [ "${packageFormat}" = "ipk" ]; then
    buildArguments+=("CONFIG_USE_APK=")
fi
if [ "${buildTests}" = "1" ]; then
    # SDK 默认在打包后删除编译目录，测试程序会一起被删，所以在命令行关掉
    buildArguments+=("OPENWRT_MCP_TESTS=1" "CONFIG_AUTOREMOVE=")
fi
if ! make "${buildArguments[@]}" > "${outputDir}/build.log" 2>&1; then
    echo "编译失败，日志最后 60 行：" >&2
    tail -n 60 "${outputDir}/build.log" >&2 || true
    exit 1
fi

# 4) 复制软件包文件
packageSuffix="${packageFormat}"
packageCopied=0
while IFS= read -r packageFile; do
    cp -f "${packageFile}" "${outputDir}/"
    packageCopied=1
done < <(find bin -type f -name "openwrt-mcp[-_]*.${packageSuffix}" -print)
if [ "${packageCopied}" -eq 0 ]; then
    echo "在 bin 下没有找到 openwrt-mcp 的 ${packageSuffix} 软件包" >&2
    tail -n 60 "${outputDir}/build.log" >&2 || true
    exit 1
fi

# 5) 复制程序与测试程序
programFound=0
for candidateProgram in build_dir/target-*/openwrt-mcp-0.1.0/.pkgdir/openwrt-mcp/usr/sbin/openwrt-mcp; do
    if [ -f "${candidateProgram}" ]; then
        cp -f "${candidateProgram}" "${outputDir}/openwrt-mcp"
        programFound=1
        break
    fi
done
if [ "${programFound}" -eq 0 ]; then
    echo "没有找到编译出的 openwrt-mcp 程序" >&2
    exit 1
fi

if [ "${buildTests}" = "1" ]; then
    testProgram="$( { find build_dir/target-* -type f -name OpenWrtMcpTests -print 2> /dev/null || true; } | head -n 1)"
    if [ -z "${testProgram}" ]; then
        echo "没有找到 OpenWrtMcpTests" >&2
        exit 1
    fi
    cp -f "${testProgram}" "${outputDir}/OpenWrtMcpTests"
fi

# 6) 复制运行所需的库
mkdir -p "${outputDir}/lib"
for libFile in staging_dir/toolchain-*/lib/ld-musl-*.so.1 \
    staging_dir/toolchain-*/lib/libgcc_s.so.1 \
    staging_dir/target-*/usr/lib/libjson-c.so.5; do
    if [ -f "${libFile}" ]; then
        cp -L "${libFile}" "${outputDir}/lib/"
    fi
done
# 三个库缺一个都不行，缺了就把名字写到 stderr
if ! compgen -G "${outputDir}/lib/ld-musl-*.so.1" > /dev/null; then
    echo "缺少加载器：ld-musl-*.so.1" >&2
    exit 1
fi
if [ ! -f "${outputDir}/lib/libgcc_s.so.1" ]; then
    echo "缺少库：libgcc_s.so.1" >&2
    exit 1
fi
if [ ! -f "${outputDir}/lib/libjson-c.so.5" ]; then
    echo "缺少库：libjson-c.so.5" >&2
    exit 1
fi

# 7) 用工具链自带的 readelf 读取需要的动态库
readElfProgram=""
for candidateReadElf in staging_dir/toolchain-*/bin/*-openwrt-linux*-readelf; do
    if [ -x "${candidateReadElf}" ]; then
        readElfProgram="${candidateReadElf}"
        break
    fi
done
if [ -z "${readElfProgram}" ]; then
    echo "没有找到工具链自带的 readelf" >&2
    exit 1
fi
"${readElfProgram}" -d "${outputDir}/openwrt-mcp" | sed -nE 's/.*\(NEEDED\).*\[(.*)\].*/\1/p' > "${outputDir}/needed.txt"
if [ ! -s "${outputDir}/needed.txt" ]; then
    echo "没有读到依赖库" >&2
    exit 1
fi
