# 安装客户端与路由端

除了命令行工具 `acktierd`，AckTier 还提供以下图形界面与路由器集成方案，共享同一套所有权签名校验与加密数据面：

## 1. 中心 Web 管理控制台（`/admin/`）

`acktier-server` 内置了完整的 Web 管理台，无需额外安装任何前端服务器或 Node.js 运行时：
- **默认地址**：`http://127.0.0.1:8081/admin/`（或自定义 `-admin-listen` 端口，如 `https://127.0.0.1:15663/admin/`）。
- **核心能力**：初始化签名模式、实时拓扑与在线状态总览、入网申请公钥核验与审批、设备能力对比、ACL 与路由草稿编辑、访问预览模拟、证书/密码与审计管理。
- **详细指南**：查看 [使用 Web 控制台组网](./network/web-console.md)。

> [!TIP]
> **免部署本地界面预览**
>
> 如果想先在本地预览管理台界面，可在源码根目录用 Node.js 22+ 直接启动零依赖 Mock 服务：
> ```sh
> node scripts/center-mock.mjs
> ```
> 随后浏览器访问 `http://127.0.0.1:18081/admin/` 即可体验完整视图（支持中英文切换）。

## 2. 桌面与移动端 App（Flutter）

位于仓库 `apps/acktier/` 的原生跨平台客户端，支持 **Windows、macOS、Linux、Android 与 iOS**：
- **桌面端**：提供系统托盘控制、一键粘贴邀请链接入网、本地守护进程状态监控，以及连接中心管理后台或在本机配对为可信节点。
- **移动端（Android / iOS）**：内置嵌入式 Go 数据面与系统 VPN 隧道（Android NDK / iOS PacketTunnel），支持入网审批进度追踪、Peers 视图、Ping / NetCheck / MagicDNS 诊断与网络漫游刷新。
- **详细指南**：查看 [桌面与移动端 App（Flutter）](./clients/app.md)。

## 3. OpenWrt 路由器面板（`luci-app-acktier`）

位于仓库 `apps/openwrt/`，将 Vue 3 驱动的 Cyber-Mesh Cockpit 通过 Shadow DOM 集成到 OpenWrt LuCI（**服务 → AckTier Mesh**）：
- 通过 OpenWrt 原生 `rpcd` / `ubus` 在路由器服务端安全桥接 `127.0.0.1:41920` LocalAPI，复用 LuCI 会话鉴权，不对外暴露明文控制端口。
- 集成 UCI 配置、procd 服务托管与 `nftables` 子网转发配置。
- **详细指南**：查看 [OpenWrt 路由器（LuCI）](./clients/openwrt.md)。

---

[← 返回中文专题文档目录](../README.md)
