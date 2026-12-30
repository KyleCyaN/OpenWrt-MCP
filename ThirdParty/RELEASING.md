# Releasing OpenWrt-MCP

This guide is for anyone building and distributing binary releases of OpenWrt-MCP, including both router packages (`.ipk` / `.apk`) and desktop executables (`openwrt-mcp` for Windows/Linux).

## Source & License Requirements

Whenever you distribute any binary of OpenWrt-MCP, you **must** provide the corresponding complete source code at the same location (for example, on the same release page or download directory):

1. **Project Source**: The exact source code of OpenWrt-MCP for that release version.
2. **Third-Party Source**: The source archives or exact commits for `libubox`, `ubus`, and `uci` listed in [NOTICES.md](NOTICES.md) (and `Cmake/ThirdPartyVersions.cmake`). For the static Linux desktop program, also provide the source of the `glibc` version it was built with.
3. **Build Scripts**: All build scripts and packaging files (`CMakeLists.txt`, `Cmake/`, `Package/`, `Scripts/`).
4. **License & Notice Files**: Include `LICENSE`, `ThirdParty/NOTICES.md`, and `ThirdParty/LGPL-2.1.txt`.
5. **Version & Commit Info**: Clearly state the release version number and the exact git commit hash of OpenWrt-MCP and each third-party dependency.

## Pre-Release Checklist

- [ ] Release version number and OpenWrt-MCP git commit hash are recorded in the release notes.
- [ ] `LICENSE`, `ThirdParty/NOTICES.md`, and `ThirdParty/LGPL-2.1.txt` are included in the release artifacts.
- [ ] Complete source archive for OpenWrt-MCP (including `CMakeLists.txt`, `Cmake/`, `Package/`, `Scripts/`) is uploaded alongside the binaries.
- [ ] Corresponding source archives for `libubox` (`ff13b89e82e64cdd7853419504e51ec0c7e487e0`), `ubus` (`24864e7840b3a02a9ef76284a373f6b2f00b8a9b`), and `uci` (`66127cd76c5d0bd46d5a90302cc6110f53a4e2f8`) are provided at the same location.
- [ ] The source archive of the `glibc` version in the static Linux desktop program is provided at the same location.
- [ ] Both router packages and desktop binaries are covered by the source and license bundle.

---

# 发布 OpenWrt-MCP

本指南面向构建并分发 OpenWrt-MCP 二进制发行版的人员，适用于路由器软件包（`.ipk` / `.apk`）和电脑端程序（Windows / Linux 版 `openwrt-mcp`）。

## 源码与许可证要求

发布任何二进制文件时，**必须**在同一发布位置提供对应的完整源码：

1. **本项目源码**：该发行版本对应的 OpenWrt-MCP 完整源码。
2. **第三方库源码**：[NOTICES.md](NOTICES.md)（及 `Cmake/ThirdPartyVersions.cmake`）中列出的 `libubox`、`ubus`、`uci` 三个库对应提交号的源码。对静态的 Linux 电脑端程序，还要提供编译时所用版本的 `glibc` 源码。
3. **构建脚本**：全部构建与打包脚本（`CMakeLists.txt`、`Cmake/`、`Package/`、`Scripts/`）。
4. **许可证与声明文件**：随发行包附上 `LICENSE`、`ThirdParty/NOTICES.md` 和 `ThirdParty/LGPL-2.1.txt`。
5. **版本与提交号**：明确标明发行版本号，以及 OpenWrt-MCP 和各第三方依赖的提交号。

## 发布前检查清单

- [ ] 已在发布说明中写明版本号和 OpenWrt-MCP 的提交号。
- [ ] 发行包中已附上 `LICENSE`、`ThirdParty/NOTICES.md` 和 `ThirdParty/LGPL-2.1.txt`。
- [ ] 已在同一位置提供 OpenWrt-MCP 的完整源码（含 `CMakeLists.txt`、`Cmake/`、`Package/`、`Scripts/`）。
- [ ] 已在同一位置提供 `libubox`（`ff13b89e82e64cdd7853419504e51ec0c7e487e0`）、`ubus`（`24864e7840b3a02a9ef76284a373f6b2f00b8a9b`）、`uci`（`66127cd76c5d0bd46d5a90302cc6110f53a4e2f8`）对应提交的源码。
- [ ] 已在同一位置提供 Linux 静态电脑端程序所用版本的 `glibc` 源码。
- [ ] 路由器软件包和电脑端程序均已满足上述源码与许可证要求。
