# AckTier 中文专题文档目录

> **返回仓库首页**：[仓库中文首页 (README_ZH.md)](../README_ZH.md) | [English README](../README.md)

**AckTier** 是一款由 Go 语言编写的跨平台安全 Mesh 异地组网方案，融合了**所有权 Ed25519 签名信任**、**多协议自适应直连（UDP / HY2 / TCP / AnyTLS）**与**多跳 Peer Mesh 中继**。

> **一站式部署手册**：[完整使用与部署指南（中文）](USER_GUIDE_ZH.md) | [Complete Guide (English)](USER_GUIDE.md) | [Docker 与 JSON/JSONC 配置指南](DOCKER_AND_CONFIG_ZH.md) | [反向代理部署指南](REVERSE_PROXY_ZH.md)

## 核心特点一览

- **双模式所有权签名**：支持默认中心托管签名与只读中心可信节点模式，节点独立验签并防回滚。
- **端到端加密**：X25519 双向认证前向安全握手，按硬件能力协商 AES-256-GCM 或 ChaCha20-Poly1305，共用防重放窗口。
- **四协议智能选路**：原生支持 UDP、TCP、Hysteria 2（QUIC/UDP）与 AnyTLS（TLS/TCP），周期探测 RTT/抖动/丢包并平滑切路。
- **高效 NAT 穿透**：双端口 STUN、L2 局域网发现、UPnP/NAT-PMP 映射、`CallMeMaybe` 协同打洞与对称 NAT 端口预测。
- **多跳 Peer Mesh 中继**：最多 4 跳 Dijkstra 丢包/抖动感知选路，支持仅信令禁数据中继模式（`-disable-relay-data`）。
- **子网代理与出口节点**：内置 gVisor userspace 网关与 Linux 原生 `nftables` 自动切换，客户端提供 WFP/NRPT 与路由防泄漏保护。
- **全平台生态**：单文件 CLI（`acktierd`）、内置 Web 管理台 `/admin/`、Flutter 桌面/移动 App、OpenWrt LuCI 面板与 Go SDK（`pkg/acknet` / `pkg/client`）。

---

## 文档目录

### 1. 开始

- [功能简介](guide/introduction.md)
- [下载与校验](guide/download.md)
- [安装 CLI（acktierd）](guide/installation.md)
- [安装客户端与路由端](guide/installation-clients.md)
- [常见问题](guide/faq.md)

### 2. 中心服务器部署、反向代理与容器编排

- [部署总览与端口规划](guide/center/overview.md)
- [安装与运行中心](guide/center/deploy.md)
- [签名模式与信任模型](guide/center/signing-modes.md)（进阶参考：[所有权控制与存储说明（英文）](OWNER_CONTROL.md)）
- [TLS 证书与内置 ACME](guide/center/tls-acme.md)（进阶参考：[TLS & ACME 详细指南（英文）](TLS_AND_ACME.md)）
- [反向代理部署指南（Lucky / 1Panel / 宝塔 / Caddy / Nginx / Traefik）](REVERSE_PROXY_ZH.md)（[English](REVERSE_PROXY.md)）
- [Docker 容器部署与 JSON/JSONC 配置文件完整参考](DOCKER_AND_CONFIG_ZH.md)（[English](DOCKER_AND_CONFIG.md)）
- **`deploy/` 官方即用配置与编排模板**：
  - **JSONC 配置文件**：[`server.example.json`](../deploy/config/server.example.json)（域名反代中心）、[`server-acme-ip.example.json`](../deploy/config/server-acme-ip.example.json)（纯公网 IP 内置 ACME）、[`client.example.json`](../deploy/config/client.example.json)（客户端 / 子网路由 / 出口节点）
  - **Docker Compose 编排**：[`docker-compose.server.yml`](../deploy/docker/docker-compose.server.yml)（独立中心）、[`docker-compose.caddy.yml`](../deploy/docker/docker-compose.caddy.yml)（中心 + Caddy 自动 HTTPS）、[`docker-compose.client.yml`](../deploy/docker/docker-compose.client.yml)（容器客户端 / 网关）
  - **反向代理配置**：[`deploy/reverse-proxy/README.md`](../deploy/reverse-proxy/README.md)、[`Caddyfile`](../deploy/reverse-proxy/Caddyfile)、[`nginx.conf`](../deploy/reverse-proxy/nginx.conf)、[`traefik-dynamic.yml`](../deploy/reverse-proxy/traefik-dynamic.yml)、[`apache-vhost.conf`](../deploy/reverse-proxy/apache-vhost.conf)

### 3. 命令行工具组网（`acktierd`）

- [命令行工具组网总览](guide/networking.md)
- [快速组网](guide/network/quick-networking.md)
- [使用 Web 控制台组网](guide/network/web-console.md)
- [子网代理（点对网 / 网对网）](guide/network/subnet-router.md)
- [出口节点（Exit Node）](guide/network/exit-node.md)
- [多协议直连与 Peer Mesh](guide/network/transports-and-mesh.md)
- **高级功能**：
  - [无 TUN 模式（免 Root 权限）](guide/network/no-tun.md)
  - [魔法 DNS（MagicDNS）](guide/network/magic-dns.md)
  - [ACL 访问控制](guide/network/acl.md)
  - [NAT 穿透与漫游优化](guide/network/nat-and-roaming.md)
- **开机自启（注册服务）**：
  - [一键安装系统服务](guide/network/service-install.md)
  - [安装为 Linux systemd 服务](guide/network/service-systemd.md)
  - [安装为 Windows 任务计划与服务](guide/network/service-windows.md)
- [命令行参数与配置参考](guide/network/cli-reference.md)（JSON/JSONC `-config` 字段总表见 [Docker 与配置文件指南](DOCKER_AND_CONFIG_ZH.md)）

### 4. 图形界面与路由器组网

- [桌面与移动端 App（Flutter）](guide/clients/app.md)
- [OpenWrt 路由器（luci-app-acktier）](guide/clients/openwrt.md)

### 5. Go SDK 与应用嵌入

- [无特权内嵌网络（pkg/acknet）](guide/sdk/acknet.md)
- [完整节点与控制 API（pkg/client）](guide/sdk/client.md)

### 6. 架构、维护与规划

- [核心架构与故障切换](guide/architecture.md)
- [无公网 VPS 组网与中心节点抗过载架构](NO_VPS_ARCHITECTURE.md)
- [升级与卸载](guide/upgrade-and-remove.md)
- [路线图（Roadmap）](guide/roadmap.md)
