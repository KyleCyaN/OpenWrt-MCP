# SPDX-License-Identifier: GPL-3.0-only
include $(TOPDIR)/rules.mk

PKG_NAME:=openwrt-mcp
PKG_VERSION:=0.1.0
PKG_RELEASE:=1
PKG_LICENSE:=GPL-3.0-only
PKG_LICENSE_FILES:=LICENSE
PKG_BUILD_FLAGS:=gc-sections lto

include $(INCLUDE_DIR)/package.mk
include $(INCLUDE_DIR)/cmake.mk

# 第三方依赖的名字：与官方 25.12.7 的命名一致
LIBUBOX_NAME:=libubox-2026.11.02~ff13b89e
UBUS_NAME:=ubus-2026.06.28~24864e78
UCI_NAME:=uci-2025.12.02~66127cd7

# 三个第三方提交号与校验值与官方 25.12.7 相同。
# 这三个提交号要与 Cmake/ThirdPartyVersions.cmake 一致。

define Download/libubox
  PROTO:=git
  URL:=$(PROJECT_GIT)/project/libubox.git
  SOURCE_VERSION:=ff13b89e82e64cdd7853419504e51ec0c7e487e0
  SUBDIR:=$(LIBUBOX_NAME)
  FILE:=$(LIBUBOX_NAME).tar.zst
  MIRROR_HASH:=85cd7eb507b6f48922aab16c1dd6b5ce62493dbb1c7369536b73a350c94e1a15
endef

define Download/ubus
  PROTO:=git
  URL:=$(PROJECT_GIT)/project/ubus.git
  SOURCE_VERSION:=24864e7840b3a02a9ef76284a373f6b2f00b8a9b
  SUBDIR:=$(UBUS_NAME)
  FILE:=$(UBUS_NAME).tar.zst
  MIRROR_HASH:=33072c12e6d9a1fd59e3774f029575df61393b5a465486726609ff59314b8a84
endef

define Download/uci
  PROTO:=git
  URL:=$(PROJECT_GIT)/project/uci.git
  SOURCE_VERSION:=66127cd76c5d0bd46d5a90302cc6110f53a4e2f8
  SUBDIR:=$(UCI_NAME)
  FILE:=$(UCI_NAME).tar.zst
  MIRROR_HASH:=ff23a9825aeac8da14a7142e985d598043c0287a463279f24863c580622bf18d
endef

$(eval $(call Download,libubox))
$(eval $(call Download,ubus))
$(eval $(call Download,uci))

CMAKE_OPTIONS+=\
	-DLIBUBOX_SOURCE_DIR=$(PKG_BUILD_DIR)/ThirdParty/$(LIBUBOX_NAME) \
	-DUBUS_SOURCE_DIR=$(PKG_BUILD_DIR)/ThirdParty/$(UBUS_NAME) \
	-DUCI_SOURCE_DIR=$(PKG_BUILD_DIR)/ThirdParty/$(UCI_NAME) \
	-DENABLE_TESTS=$(if $(OPENWRT_MCP_TESTS),ON,OFF)

# 安装前脚本的原因：
# opkg 在这个脚本失败时会停止安装；
# apk 不会停止，它会覆盖 /usr/sbin 下的文件，只把 /etc 下的新文件存成 .apk-new，所以要先备份旧程序。
# 脚本不删除、不移动任何已有文件。

define Package/openwrt-mcp
  SECTION:=net
  CATEGORY:=Network
  TITLE:=MCP server for OpenWrt devices
  DEPENDS:=+libjson-c
endef

define Package/openwrt-mcp/conffiles
/etc/config/openwrt-mcp
endef

define Package/openwrt-mcp/description
MCP server for OpenWrt devices over SSH (stdio) or HTTP. Read-only tools are enabled by default; tools that change the device must be allowed in /etc/config/openwrt-mcp.
endef

define Package/openwrt-mcp/preinst
#!/bin/sh
[ -z "$${IPKG_INSTROOT}" ] || exit 0
script=/etc/init.d/openwrt-mcp
program=/usr/sbin/openwrt-mcp
backup=/root/openwrt-mcp.before-package
if [ -e "$$script" ]; then
	grep -q '^# openwrt-mcp-package ' "$$script" && exit 0
elif [ ! -e "$$program" ]; then
	exit 0
fi
if [ -e "$$program" ] && [ ! -e "$$backup" ]; then
	cp -p "$$program" "$$backup"
fi
echo "openwrt-mcp: files from another program with the same name are present: $$script $$program" >&2
echo "openwrt-mcp: stop that program, move its files away and install again" >&2
exit 1
endef

# 准备源码：复制顶层构建文件，并把三个第三方源码包解压到 ThirdParty
define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)/ThirdParty
	$(CP) $(CURDIR)/../../CMakeLists.txt $(PKG_BUILD_DIR)/
	$(CP) $(CURDIR)/../../Cmake $(PKG_BUILD_DIR)/
	$(CP) $(CURDIR)/../../Source $(PKG_BUILD_DIR)/
	$(CP) $(CURDIR)/../../Tests $(PKG_BUILD_DIR)/
	$(CP) $(CURDIR)/../../Scripts $(PKG_BUILD_DIR)/
	$(CP) $(CURDIR)/../../Plugins $(PKG_BUILD_DIR)/
	$(TAR) --zstd -C $(PKG_BUILD_DIR)/ThirdParty -xf $(DL_DIR)/$(LIBUBOX_NAME).tar.zst
	$(TAR) --zstd -C $(PKG_BUILD_DIR)/ThirdParty -xf $(DL_DIR)/$(UBUS_NAME).tar.zst
	$(TAR) --zstd -C $(PKG_BUILD_DIR)/ThirdParty -xf $(DL_DIR)/$(UCI_NAME).tar.zst
endef

define Package/openwrt-mcp/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/usr/sbin/openwrt-mcp $(1)/usr/sbin/
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/openwrt-mcp.init $(1)/etc/init.d/openwrt-mcp
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/openwrt-mcp.config $(1)/etc/config/openwrt-mcp
endef

$(eval $(call BuildPackage,openwrt-mcp))
