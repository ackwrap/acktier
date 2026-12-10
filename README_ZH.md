<div align="center">
  <img src="web/shared/public/acktier-icon.svg" alt="AckTier" width="84" />

  # AckTier

  *基于所有权 Ed25519 签名的零信任异地组网与多协议智能穿透网格 —— 原生支持 `UDP` · `TCP` · `Hysteria 2` · `AnyTLS` 四协议直连、多跳 Peer Mesh 中继与全平台客户端。*

  [![CI](https://github.com/ackwrap/acktier/actions/workflows/ci.yml/badge.svg?branch=devel)](https://github.com/ackwrap/acktier/actions/workflows/ci.yml)
  [![Docker GHCR](https://img.shields.io/badge/Docker-GHCR-2496ED?logo=docker&logoColor=white)](https://github.com/ackwrap/acktier/pkgs/container/acktier-server)
  [![Release](https://img.shields.io/github/v/release/ackwrap/acktier?include_prereleases&label=release&color=0d9488)](https://github.com/ackwrap/acktier/releases)
  [![Go 1.27+](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](https://go.dev/)
  [![Platforms](https://img.shields.io/badge/Platforms-Linux%20%7C%20Windows%20%7C%20macOS%20%7C%20Android%20%7C%20iOS%20%7C%20OpenWrt%20%7C%20Docker-3b73e0)](#全平台支持矩阵)

  **[English](README.md)** | **简体中文**

  [全平台界面预览](#全平台界面预览) · [核心特性](#核心特性) · [全平台支持矩阵](#全平台支持矩阵) · [3 分钟快速部署](#3-分钟快速部署) · [Docker 与反向代理](#docker-与反向代理) · [Go SDK 嵌入](#go-sdk-嵌入) · [完整文档目录](#完整文档目录)
</div>

---

## 全平台界面预览

AckTier 为云端协调中心、桌面工作站、移动设备、OpenWrt 家庭与企业网关、无头容器及内嵌 Go 微服务提供一致的零信任异地组网体验。

### 1. 中心 Web 管理控制台（`acktier-server` `/admin/`）

原生支持**中心托管签名**与**只读中心 + 可信节点签名**双模式架构，提供实时 Mesh 拓扑与链路质量遥测、多租户视图、节点公钥核验与入网审批、可视化 ACL 策略工作台、版本发布与审计日志，并支持 **简体中文 / English** 一键切换。

| 实时网格拓扑与全局概览 | 可视化 ACL 访问控制与策略工作台 |
| :---: | :---: |
| <img src="docs/images/center-web-overview.png" alt="AckTier 中心 Web 管理台 — 全局概览与实时 Mesh 拓扑" width="100%" /> | <img src="docs/images/center-web-policy.png" alt="AckTier 中心 Web 管理台 — 可视化 ACL 与策略工作台" width="100%" /> |

### 2. 桌面客户端 — Windows · macOS · Linux（[`apps/acktier`](apps/acktier/)）

原生 Flutter 跨平台桌面客户端，提供系统托盘常驻、一键入网、三级 **Exit Protection 出口防泄漏保护**（Windows WFP 防火墙 + NRPT 域名策略、macOS 按网络服务 DNS 备份与异常自愈、Linux `nftables` + `systemd-resolved`）、对端传输协议锁定及内置可信节点策略签发台。

<p align="center">
  <img src="docs/images/desktop-app.png" alt="AckTier 桌面客户端（Windows · macOS · Linux）" width="96%" />
</p>

### 3. 移动客户端 — iOS · Android（[`apps/acktier`](apps/acktier/)）

深度集成 iOS `NetworkExtension` 与 Android `VpnService` 系统级隧道接口，支持 Wi-Fi 与 5G 蜂窝网络切换**零断流无感漫游**、扫码 / 邀请码快捷入网、一键切换出口节点（Exit Node）以及实时对端延迟与协议状态监测。

<p align="center">
  <img src="docs/images/mobile-app.png" alt="AckTier 移动客户端（iOS 与 Android）" width="92%" />
</p>

### 4. OpenWrt 软路由控制舱 — LuCI 插件（`luci-app-acktier`）

提供原生 `x86_64` 与 `aarch64` 架构 `.ipk` 安装包（`acktierd` + `luci-app-acktier`），零配置打通异地局域网 LAN-to-LAN 子网路由，支持 Linux `nftables` 内核级转发自动加速、SOCKS5 / `sub2proxy` 出口上游链式代理，以及在路由器本地托管可信节点签名私钥。

<p align="center">
  <img src="docs/images/openwrt-luci.png" alt="AckTier OpenWrt LuCI 路由器控制面板" width="96%" />
</p>

### 5. 统一 CLI 与无头服务端 / 容器守护进程（`acktierd`）

单一静态编译二进制融合节点守护进程（系统 `-tun os` 或免特权用户态 `-tun memory`）、声明式 JSON/JSONC 配置文件（`-config`）、全链路诊断套件（`status`、`mesh`、`netcheck`、`ping`、`dns`）、无中心服务器直连组网（`acktierd p2p`）与离线/可信节点策略签发。

<p align="center">
  <img src="docs/images/cli-terminal.svg" alt="AckTier 统一命令行工具与无头守护进程" width="96%" />
</p>

---

## 核心特性

- **双模式所有权 Ed25519 签名零信任模型** —— 既可使用开箱即用的**中心托管签名**，也可切换为**可信节点模式**（由唯一配对设备持钥签名，中心 Web 控制台严格只读、不触碰授权私钥）。所有节点本地固定（Pin）所有者公钥并强制执行单调版本号防回滚验签。
- **1-RTT 端到端加密与四协议自适应直连** —— 前向安全的 X25519 双向握手按双方硬件能力选择 AES-256-GCM 或 ChaCha20-Poly1305。**`UDP`**、**`TCP`**、**`Hysteria 2`**（QUIC/UDP）与 **`AnyTLS`**（TLS/TCP）共用端到端加密和防重放检查。HY2 对端可协商用 QUIC 数据报传送 IP 流量。
- **高成功率 NAT 穿透与移动无感漫游** —— 内置双端口 STUN NAT 类型识别、L2 局域网组播发现、UPnP / NAT-PMP 自动端口映射、`CallMeMaybe` 协同打洞与对称型 NAT 端口预测，跨运营商及网络切换保持直连不断流。
- **丢包感知多跳 Peer Mesh 中继与弹性兜底** —— 当直连受阻时，自动按 RTT、丢包与抖动计算最多 4 跳的双向认证 Dijkstra 对等节点中继路径，最终以中心 WebSocket `/relay` 兜底（支持 `-disable-relay-data` 纯信令防过载模式及无 VPS 的 `acktierd p2p` 模式）。
- **子网路由、出口节点与系统级防泄漏** —— 内置 gVisor 用户态网关与 Linux 原生 `nftables` 内核转发自动协同，支持 MagicDNS（`*.ack.internal`）、SOCKS5 / `sub2proxy` 上游出口分流及全桌面平台系统级路由/DNS 防泄漏保护。
- **双静态二进制、JSONC 声明式配置与 Go SDK** —— 零外部运行时依赖（仅 `acktier-server` 与 `acktierd`），支持带注释的严格 JSON/JSONC 配置与命令行覆盖、多架构 GHCR 容器镜像，以及免 Root 嵌入任意 Go 应用的 `pkg/acknet` SDK。

```mermaid
flowchart LR
  Owner["所有者 Ed25519 密钥 (中心托管 或 可信节点持钥)"] -->|"签发 NetMap 与 ACL 策略"| Center["acktier-server (控制流 · 双端口 STUN · /admin/)"]
  Proxy["反向代理 :443 或 内置 ACME 证书"] <--> Center
  Center -->|"本地公钥验签与连接候选下发"| NodeA["节点 A (桌面 · 移动 · OpenWrt · CLI · SDK)"]
  Center -->|"本地公钥验签与连接候选下发"| NodeB["节点 B (对端节点 · 子网路由 · 出口节点)"]
  NodeA <-->|"1. 四协议自适应端到端直连 (UDP · HY2 · TCP · AnyTLS)"| NodeB
  NodeA <-->|"2. 认证多跳 Peer Mesh 中继 (<= 4 跳)"| Mesh["中间对等跳板节点"]
  Mesh <--> NodeB
  NodeA -.->|"3. 加密 WebSocket 兜底中继 (/relay)"| Center
  Center -.-> NodeB
```

---

## 全平台支持矩阵

| 运行平台 | 发布产物 / 容器镜像 | 虚拟网卡与转发引擎 | 核心亮点 |
| :--- | :--- | :--- | :--- |
| **中心服务器** | `acktier-server` · `ghcr.io/ackwrap/acktier-server` | HTTPS 控制长连接、WebSocket `/relay`、双端口 UDP STUN | 内嵌 `/admin/` 双语控制台、SQLite 存储、内置纯 IP/域名 ACME、TLS 证书零断流热重载、完美适配反向代理 |
| **Linux** (`amd64`, `arm64`, `386`) | `acktierd` · `acktier-desktop` | 内核 `/dev/net/tun` + 原生 `nftables` 硬件级转发，或 `-tun memory` | `systemd` 服务集成、`nftables` + `systemd-resolved` 出口防泄漏、服务器守护与桌面图形界面兼备 |
| **Windows** (`amd64`, `arm64`, `386`) | `acktierd.exe`（附 `wintun.dll`）· `acktier-desktop` | 内置官方 Wintun 高性能网卡 + 用户态网关，或 `-tun memory` | WFP 防火墙阻断 + NRPT 域名防泄漏、系统托盘控制、支持注册 Windows 系统服务 |
| **macOS** (`arm64`, `amd64`) | `acktier-desktop` (`.app`) · `acktierd` | 系统原生 `utunN` 接口 + 用户态网关，或 `-tun memory` | 按网络服务备份 DNS 与崩溃自愈恢复、桌面与菜单栏管理、内置可信节点签发工作台 |
| **Android & iOS** | [`apps/acktier`](apps/acktier/) 移动端 App | Android `VpnService` · iOS `NetworkExtension` 数据包隧道 | Wi-Fi / 5G 零断流切换漫游、二维码与邀请码入网、一键出口节点切换、实时对端链路遥测 |
| **OpenWrt 路由器** (`x86_64`, `aarch64`) | `acktierd` + `luci-app-acktier` (`.ipk`) | 内核 TUN + OpenWrt 原生 `nftables` (`fw4`) 局域网转发 | 零配置异地局域网 LAN-to-LAN 互通、SOCKS5 / `sub2proxy` 出口链式分流、路由器本地可信节点签名 |
| **Docker 客户端 / 网关** | `ghcr.io/ackwrap/acktierd` (`amd64`, `arm64`) | `CAP_NET_ADMIN` + `/dev/net/tun`（含 `iproute2`/`nftables`）或 `-tun memory` | 自动加载 `/etc/acktier/client.json`（JSON/JSONC），一行 Compose 部署旁路由或出口容器 |
| **Go 应用内嵌 SDK** | `pkg/acknet` · `pkg/client` | 免特权进程内用户态 TCP/UDP 协议栈（`TUNCustom`） | 直接提供 `Listen`、`Dial`、`ListenPacket`、`HTTPClient`、`ListenSOCKS5`、`DaemonClient` 与 `AdminClient` |

各平台预编译中心包与客户端包（附 `SHA256SUMS.txt` 校验值）均发布于 **[GitHub Releases](https://github.com/ackwrap/acktier/releases)**。

---

## 3 分钟快速部署

### Docker 与反向代理

官方多架构（`linux/amd64`、`linux/arm64`）镜像启动时自动加载 `/etc/acktier/server.json` 与 `/etc/acktier/client.json`（支持标准 JSON 及带 `//`、`/* */` 注释的 JSONC，命令行显式参数优先级高于配置文件）：

```sh
# 1. 启动中心服务器容器（回环端口交由宿主机反向代理反代 :443，UDP 直通双端口 STUN）
docker run -d --name acktier-server --restart unless-stopped \
  -p 127.0.0.1:15662:15662/tcp -p 3478:3478/udp -p 3479:3479/udp \
  -v /opt/acktier/server.json:/etc/acktier/server.json:ro \
  -v acktier-server-data:/data \
  ghcr.io/ackwrap/acktier-server:latest

# 2. 启动客户端 / 子网路由 / 出口节点容器（无特权容器可改用 -tun memory）
docker run -d --name acktierd --restart unless-stopped \
  --cap-add NET_ADMIN --device /dev/net/tun:/dev/net/tun --sysctl net.ipv4.ip_forward=1 \
  -v /opt/acktier/client.json:/etc/acktier/client.json:ro \
  -v acktier-client-data:/var/lib/acktier \
  ghcr.io/ackwrap/acktierd:latest
```

开箱即用的官方编排与配置模板：
- **Docker Compose**：[`deploy/docker/docker-compose.caddy.yml`](deploy/docker/docker-compose.caddy.yml)（中心 + Caddy 自动 HTTPS 一键栈）、[`docker-compose.server.yml`](deploy/docker/docker-compose.server.yml)、[`docker-compose.client.yml`](deploy/docker/docker-compose.client.yml)
- **JSONC 配置模板**：[`deploy/config/server.example.json`](deploy/config/server.example.json)、[`server-acme-ip.example.json`](deploy/config/server-acme-ip.example.json)、[`client.example.json`](deploy/config/client.example.json)
- **反向代理配置**：[`deploy/reverse-proxy/`](deploy/reverse-proxy/README.md)（`Caddyfile`、`nginx.conf`、`traefik-dynamic.yml`、`apache-vhost.conf`，以及 [`docs/REVERSE_PROXY_ZH.md`](docs/REVERSE_PROXY_ZH.md) 中的 **1Panel / 宝塔面板 / Lucky** 图文级配置步骤）

### 纯公网 IP（内置 ACME 免域名）与域名反向代理

```sh
# 方案 A — 纯公网 IP 免域名部署：自动启用 Let's Encrypt shortlived 短期公网 IP 证书
# 需放行公网 80/TCP 或 443/TCP 用于自动续期；TCP 控制与 UDP STUN 复用 15662/15663 端口。
acktier-server -listen :15662 -admin-listen 127.0.0.1:15663 \
  -stun :15662 -stun-alt :15663 -acme-hosts 203.0.113.10 -managed-owner

# 方案 B — 域名 + 反向代理复用 :443（Caddy / Nginx / Traefik / 1Panel / 宝塔 / Lucky）
# 单端口合并节点与管理台监听 (-admin-listen same)，对外直接呈现无端口号的 https:// 地址。
acktier-server -listen 127.0.0.1:15662 -admin-listen same \
  -trusted-proxies loopback -public-url https://vpn.example.com \
  -stun :3478 -stun-alt :3479 -managed-owner
```

> **提示**：外部 `-tls-cert` / `-tls-key` 证书更新后会自动**零断流热重载**；若纯 IP 服务器无法开放 `80`/`443` 端口，可签发自建私有 CA IP 证书并在客户端指定 `-tls-ca`，详见 [`docs/guide/center/tls-acme.md`](docs/guide/center/tls-acme.md) 与 [`docs/TLS_AND_ACME.md`](docs/TLS_AND_ACME.md)。

### 源码构建与 Web 控制台零依赖预览

```sh
# 编译全部两个静态可执行文件（需 Go 1.27.4+；本地多阶段容器构建参见根目录 Dockerfile）
go build -o bin/ ./cmd/...

# 启动本地回环测试中心（初始管理员密码生成于 ./data/server-credentials.json）
./bin/acktier-server -listen 127.0.0.1:8080 -admin-listen 127.0.0.1:8081 -stun= -stun-alt= -managed-owner

# 在另一终端启动免特权内存态节点并提交入网申请
./bin/acktierd -state ./data/node1.json -tun memory -upnp=false -lan-discovery=false \
  -udp 127.0.0.1:0 -tcp= -hy2= -anytls=
./bin/acktierd up --server http://127.0.0.1:8080 --auth-key "<PRE_AUTH_KEY>"
```

**零依赖预览中心 Web 管理台**（仅需 Node.js 22+，无需安装 npm 依赖或启动 Go 服务端）：

```sh
node scripts/center-mock.mjs   # 浏览器访问 http://127.0.0.1:18081/admin/
```

支持 `--scenario empty|expired|setup|login`（登录演示密码：`mock-preview`）与 `--port <端口>`。若修改了 [`web/admin/`](web/admin/) 中的 Vue 视图，提交前执行 `npm run build --prefix web/admin` 重新生成内嵌前端静态资源。

---

## Go SDK 嵌入

借助 `github.com/ackwrap/acktier/pkg/acknet`，无需 `root`/管理员权限、无需安装 Wintun 驱动，也不会改动宿主机路由表，即可在任意 Go 程序进程内嵌入端到端加密虚拟网络：

```go
srv := &acknet.Server{
	Hostname: "order-api", ControlURL: "https://vpn.example.com",
	AuthKey: os.Getenv("ACKTIER_AUTHKEY"), StateDir: "./data/order-api",
	OwnerTrustFile: "./trust.json", RequireOwner: true,
}
defer srv.Close()

ln, err := srv.Listen("tcp", ":8080")                                  // 在虚拟组网地址上直接暴露 HTTP/gRPC
resp, err := srv.HTTPClient().Get("http://db.ack.internal:8080/ready") // 通过 MagicDNS 访问组网对端服务
conn, err := srv.Dial(ctx, "tcp", "192.168.50.10:5432")                // 直连远端子网路由内网地址
socksLn, err := srv.ListenSOCKS5("127.0.0.1:1080")                     // 为本地进程提供 SOCKS5 代理入口
```

如需嵌入完整节点生命周期、通过本地 API 控制守护进程（`DaemonClient`）或自动化编排管理中心（`AdminClient`），可使用 `pkg/client` —— 详见 **[无特权内嵌网络指南](docs/guide/sdk/acknet.md)** 与 **[Go SDK Guide (English)](docs/SDK_GUIDE.md)**。

---

## 完整文档目录

| 专题文档 | 简体中文 | English |
| :--- | :--- | :--- |
| **一站式完整使用与部署指南** | [`docs/USER_GUIDE_ZH.md`](docs/USER_GUIDE_ZH.md) | [`docs/USER_GUIDE.md`](docs/USER_GUIDE.md) |
| **中文专题文档总目录（分章节教程）** | [`docs/README.md`](docs/README.md) | [`docs/INSTALL.md`](docs/INSTALL.md) |
| **Docker 容器部署与 JSON/JSONC 配置参考** | [`docs/DOCKER_AND_CONFIG_ZH.md`](docs/DOCKER_AND_CONFIG_ZH.md) | [`docs/DOCKER_AND_CONFIG.md`](docs/DOCKER_AND_CONFIG.md) |
| **反向代理部署指南（1Panel / 宝塔 / Lucky / Caddy / Nginx）** | [`docs/REVERSE_PROXY_ZH.md`](docs/REVERSE_PROXY_ZH.md) | [`docs/REVERSE_PROXY.md`](docs/REVERSE_PROXY.md) |
| **中心 TLS 证书、私有 CA 与内置纯 IP ACME** | [`docs/guide/center/tls-acme.md`](docs/guide/center/tls-acme.md) | [`docs/TLS_AND_ACME.md`](docs/TLS_AND_ACME.md) |
| **签名模式、可信节点与存储备份恢复** | [`docs/guide/center/signing-modes.md`](docs/guide/center/signing-modes.md) | [`docs/OWNER_CONTROL.md`](docs/OWNER_CONTROL.md) |
| **无公网 VPS 组网与中心抗过载架构** | [`docs/NO_VPS_ARCHITECTURE.md`](docs/NO_VPS_ARCHITECTURE.md) | — |
| **Go SDK 应用内嵌指南（`pkg/acknet` & `pkg/client`）** | [`docs/guide/sdk/acknet.md`](docs/guide/sdk/acknet.md) · [`client.md`](docs/guide/sdk/client.md) | [`docs/SDK_GUIDE.md`](docs/SDK_GUIDE.md) |
| **核心架构、协议能力矩阵与故障切换机制** | [`docs/guide/architecture.md`](docs/guide/architecture.md) | [`docs/CAPABILITIES.md`](docs/CAPABILITIES.md) · [`docs/PROJECT_PLAN.md`](docs/PROJECT_PLAN.md) |

### 安全运维与发版说明

- **传输层与管理台安全**：非回环部署必须启用受信任的 TLS（`/admin/` 强制要求 HTTPS 或本地回环访问；`-insecure-http` 与 `-insecure-remote-api` 仅限隔离测试使用）。请妥善保护节点状态文件、中心 SQLite 数据库（默认 `./data/center/server.sqlite`）及初始凭据文件。
- **租约保持、吊销与 ACL 规则**：控制流静默 `1m` 后自动重连且不中断现有数据隧道；离线期间节点默认保留最长 `4h` 的已签名授权（`-control-lease-ttl`，受签名过期时间上限约束），一旦收到签名吊销快照则立即生效。`autogroup:internet` 默认排除虚拟网段、私有网段、已批准子网及文档/基准测试保留段（测试或 Fake-IP 网段请显式配置如 `198.18.0.10:443` 规则）。
- **版本协同与构建发版**：当前认证对等中继（Peer Mesh）帧格式要求参与节点版本一致，请协同升级中心与节点。发版时将英文更新说明提交至 `main` 分支的 `.github/release-notes/vX.Y.Z.md`，随后推送附注标签（`git tag -a vX.Y.Z FETCH_HEAD -m "AckTier vX.Y.Z" && git push origin refs/tags/vX.Y.Z`；`-rc.1` 后缀将自动发布预发布版本并附带 `SHA256SUMS.txt`）。
