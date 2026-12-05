# SPDX-License-Identifier: Apache-2.0
# OpenWrt package Makefile for luci-app-acktier

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-acktier
PKG_VERSION:=0.1.0
PKG_RELEASE:=10

PKG_LICENSE:=Apache-2.0
PKG_MAINTAINER:=AckTier Contributors

LUCI_TITLE:=LuCI Support for AckTier Mesh VPN (Modern Cockpit UI)
LUCI_DEPENDS:=+luci-base +rpcd +curl +jsonfilter +kmod-tun
LUCI_PKGARCH:=all

define Package/luci-app-acktier/conffiles
/etc/config/acktier
endef

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
