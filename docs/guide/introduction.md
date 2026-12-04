# AckTier 简介

**AckTier** 是一款使用 Go 语言编写的简单、安全、可控的跨平台 Mesh 异地组网与内网穿透方案。它结合了**中心信令协调**、**所有权 Ed25519 签名访问控制**、**多协议自适应直连**以及**自动多跳 Peer Mesh 中继**，无需复杂网络设备即可让分散在各地的电脑、服务器、路由器与移动设备安全互通。

整个系统核心仅由 `acktier-server`（中心服务器）与 `acktierd`（节点守护进程与 CLI）两个单文件二进制程序构成，同时提供内置 Web 控制台、Flutter 跨平台 App、OpenWrt LuCI 面板以及 Go SDK。

- 🛠️ [安装 CLI 页面](./installation.md) 可查看命令行节点 `acktierd` 的安装方法。
- 🏢 [中心部署页面](./center/deploy.md) 可查看自建中心服务器 `acktier-server` 的完整部署步骤。
- 🖥️ [客户端与路由页面](./installation-clients.md) 可查看 Web 控制台、Flutter App 与 OpenWrt 面板的用法。
- 🧩 [Go SDK 页面](./sdk/acknet.md) 可查看如何将无特权虚拟网络直接嵌入 Go 应用。
- ⬇️ [下载与校验页面](./download.md) 可获取预编译发布包与 SHA-256 校验方法。

## 适用场景

- **远程办公与内网穿透**：让公司内网、家中电脑和云端服务器处于同一虚拟局域网，支持子网代理与安全访问控制。
- **异地访问 NAS 与私有服务**：随时随地通过虚拟 IP 或 MagicDNS 域名（如 `nas.ack.internal`）访问家庭 NAS、Git 仓库或开发测试环境。
- **跨网高质量互联**：当直连链路出现高丢包或拥塞时，多跳 Peer Mesh 可自动借道线路质量更优的公网跳板节点（例如 CN2 / 优质 BGP 中转）。
- **应用内嵌加密网络**：通过 `pkg/acknet` 在无 root / 无系统网卡权限的容器或微服务进程中直接建立加密通道。

## 核心特点

- **所有权签名与零信任边界**：
  - 中心默认托管签名（Web 控制台直接编辑、签发与自动续期），也可切换为**可信节点模式**（由唯一在线可信节点掌握私钥，中心控制台仅只读观察与分发密文/策略）。
  - 每台节点都在本地固定 Owner 公钥（`trust.json`），独立验证签名、网络指纹、版本号与过期时间，拒绝回滚与未授权篡改。
- **端到端强加密**：使用 1-RTT X25519 双向认证前向安全握手与 AES-256-GCM 认证加密（支持 AES-NI / ARMv8 硬件加速与 64 位防重放窗口），中继节点仅转发密文。
- **四协议传输自适应**：同时支持原生 `UDP`、`HY2`（Hysteria 2 over QUIC/UDP）、多路复用 `TCP` 与 `AnyTLS`（TLS/TCP），周期探测并按得分平滑切换，绕过单协议限速或 UDP 封锁。
- **高效 NAT 穿透**：内置双端口 STUN 类型识别（支持 `open-public` / `cone` / `symmetric` / `udp-blocked`）、L2 局域网广播发现、UPnP/NAT-PMP 端口映射与 `CallMeMaybe` 三轮协同打洞及对称 NAT 邻近端口预测。
- **多跳智能路由与黑洞恢复**：基于最近 32 次探测计算丢包与抖动成本，通过最多 4 跳的有界 Dijkstra 算法自动选路；UDP 静默断流（黑洞）时 2.5 秒触发快速探测、4.5 秒自动回退中继，切换过程不中断上层 TCP 会话。
- **跨平台无依赖**：支持 Windows（Wintun）、Linux（`/dev/net/tun`）、macOS（`utun`）、Android、iOS 及 OpenWrt 路由器，支持 x86_64、ARM64 与 32 位 x86 架构。

## 高级特性

- **子网代理与出口节点（Exit Node）**：借助内置 gVisor userspace 网络栈与 Linux 原生 `nftables` 自动转发模式，无需手动折腾复杂的系统路由与 SNAT 即可共享内网网段或全局科学/合规出口；客户端在 Windows（WFP + NRPT）和 Linux（`systemd-resolved` + 策略路由）下具备防 DNS 与流量泄漏保护。
- **魔法 DNS（MagicDNS）**：在签名地址池内保留 `.53` 与 `::53`，本地微秒级解析成员主机名与 PTR 记录。
- **有状态默认拒绝 ACL**：默认拒绝一切未放行流量（Default Deny），支持 `node:`、`nodekey:`、`tag:`、`group:`、`hosts`、IP/CIDR 与 `autogroup:internet` 选择器，并在 Web 控制台提供零流量**访问预览**模拟工具。
- **无 TUN 模式（免 Root 权限）**：支持 `-tun memory` 内存网卡冒烟测试，以及基于 `pkg/acknet` 的无特权应用内嵌与本地 `SOCKS5` 代理。
- **零断流证书热重载与可选内置 ACME**：中心外部 PEM 证书支持每 15 秒自动热重载及 `SIGHUP` 立即生效；亦可选开启内置 ACME（支持域名与 Let's Encrypt `shortlived` 公网 IPv4/IPv6 证书）。

## 组件与生态总览

| 组件 / 入口 | 定位与职责 | 适用人群 / 场景 |
| --- | --- | --- |
| `acktier-server` | 中心服务器：节点控制面、单端口中心中继、双端口 STUN、Web 管理台 `/admin/` | 运维 / 自建中心部署者 |
| `acktierd` | 统一节点守护进程与 CLI：系统 TUN、加密传输、打洞路由、诊断与可信节点管理 | 服务器、PC、容器与脚本自动化 |
| Web 管理控制台 `/admin/` | 中心内置界面：初始化向导、拓扑、入网审批、能力对比、ACL 草稿、访问预览与审计 | 中心管理员与日常运维 |
| `apps/acktier` | 原生 Flutter 跨平台客户端：共享界面覆盖 Windows / macOS / Linux / Android / iOS | 桌面与移动终端用户 |
| `apps/openwrt` | `luci-app-acktier`：Shadow DOM LuCI + Vue 3 控制面板，安全桥接本机 `acktierd` | OpenWrt 旁路由 / 主路由用户 |
| `pkg/acknet` & `pkg/client` | Go SDK：免特权应用内嵌网络、完整节点嵌入、LocalAPI 与管理 API 客户端 | Go 开发者 |

## 系统架构图

```mermaid
flowchart TB
    subgraph Signer["签名权威 (中心托管或唯一可信节点)"]
        PolicySign["签发成员、虚拟 IP、ACL、DNS、子网与出口策略"]
    end

    subgraph Center["中心服务器 (acktier-server)"]
        WebAdmin["Web 控制台 (/admin/)"]
        Stream["NDJSON 控制流与连接提示"]
        StunRelay["双端口 STUN 与回退中继"]
    end

    subgraph Node["接入节点 (acktierd)"]
        CLI["CLI / Flutter App / LuCI"]
        LocalAPI["鉴权环回 LocalAPI (127.0.0.1:41920)"]
        TUN["系统 TUN / 内存 TUN / acknet"]
        Filter["所有权验签与有状态 ACL"]
        Mesh["AES-256-GCM 加密与多跳选路"]
        Transports["UDP / TCP / HY2 / AnyTLS"]

        CLI --> LocalAPI
        LocalAPI --> TUN
        TUN <--> Filter
        Filter <--> Mesh
        Mesh <--> Transports
    end

    PolicySign -->|"上传 Ed25519 签名快照"| Stream
    PolicySign -.->|"可信渠道分发 trust.json / 入网码"| Node
    Node <==>|"HTTPS 控制面与拓扑同步"| Stream
    Transports <==>|"直连 / Peer Mesh 跳板 / 中心中继"| Peer["对端节点 (acktierd)"]
```

---

[← 返回中文专题文档目录](../README.md)
