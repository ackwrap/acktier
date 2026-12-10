# 核心架构与故障切换

本页汇总 AckTier 已实现的完整能力矩阵，以及数据包逐包选路、NAT 打洞和异常恢复流程。

## 1. 能力矩阵总览

| 领域 | 能力 | 实现说明 |
| --- | --- | --- |
| **控制与身份** | 独立所有权授权 | 固定 Owner Ed25519 公钥，节点独立验签成员、轮换、ACL 与路由 |
| | 内置 Web 管理台 | `/admin/` 提供绑定、密钥、申请审核、草稿与签名发布（可信节点模式下只读） |
| | `PreAuthKey` 入网码 | 支持单次与多次复用、过期与吊销；入网码仅用于提交申请 |
| | 稳定双栈虚拟地址 | `10.77.77.0/24`–`10.77.253.0/24` 与每网络独立 IPv6 ULA，单网络支持 512 成员 |
| | TLS 与隔离凭据 | 非回环默认验证 TLS；启动脱敏凭据；`NodeToken` 与中心源绑定 |
| | 实时 `NetMap` 流 | 长连接 HTTP/HTTPS NDJSON 流实时分发签名快照与候选地址提示 |
| **端到端安全** | 1-RTT 双向认证与前向安全 | X25519 静态+临时 ECDH 结合 HKDF-SHA256，防止并发握手重放 |
| | 会话加密与防重放 | 双方有硬件加速时使用 AES-256-GCM，否则协商 ChaCha20-Poly1305；两种算法共用防重放窗口。FIPS 模式仅使用 AES。 |
| | 认证探测与打洞包 | `Ping`、`Pong`、`PunchCoord` 携带每对端派生的 128 位 HMAC-SHA256 标签 |
| | 出口隔离与有状态回包检查 | 默认路由独立于 `AllowedIPs`，验证出口回包归属已建立出站流 |
| **四协议传输** | `UDP` / `HY2` / `TCP` / `AnyTLS` | 覆盖直连、QUIC 抗抖动、全双工复用 TCP（含反向入站）与 TLS 填充通道 |
| **NAT 与发现** | 双端口 STUN / L2 / UPnP | 识别 `open-public` / `cone` / `symmetric`（含 `PortStep`） / `udp-blocked`；UDP `41921` 局域网发现；UPnP IGD & NAT-PMP |
| | `CallMeMaybe` 协同打洞 | 通过中继交换最新候选并开展 3 轮并发探测，对称 NAT 最多预测 8 个邻近端口 |
| **自动选路与中继** | 首包立即中继 + 后台升级直连 | 打洞完成前流量通过中继立即互通，直连成功后无缝切回直连，不断 TCP 会话 |
| | 多跳 Peer Mesh | 最多 4 跳有界 Dijkstra 选路；计算 `Cost = RTT + 2*Jitter + 300ms*Loss` |
| | 劣化绕行与黑洞检测 | 跳板优 10 ms 以上时自动绕行；UDP 静默断流 2.5s 快探、4.5s 自动回退 |
| | 主动网络漫游 | `NetMonitor` 每 1.5s 轮询，或由 SDK 调用 `NotifyNetworkChange` 立即触发重测 |
| **路由、ACL 与客户端** | 子网路由 / 出口 / MagicDNS / ACL | gVisor 与 Linux 内核自动切换；`.53`/`::53` 本地解析；默认拒绝有状态 ACL |

## 2. 逐包路径选择流程（`sendWireToPeer`）

`crypto.Manager` 中的端到端加密会话直接绑定对端 `NodeKey`。因此无论物理 IP、端口、传输协议还是多跳路径发生切换，上层的 SSH、HTTP 或数据库 TCP 连接都不会中断。

```mermaid
flowchart TD
    Start["来自 TUN 或 acknet SDK 的 IP 数据包"] --> MagicDNS{"目标为 MagicDNS (.53 / ::53)?"}
    MagicDNS -->|"是"| LocalDNS["本地 MagicDNS 直接响应 (< 0.1 ms)"]
    MagicDNS -->|"否"| ACLCheck{"检查出向 ACL 并记录连接状态"}
    ACLCheck -->|"拒绝"| Drop["丢弃并累计 ACLDroppedOut"]
    ACLCheck -->|"允许"| Seal["使用协商的对端会话密钥加密"]

    Seal --> CheckDirect["检索最优存活直连候选与最短 Mesh 路径"]
    CheckDirect --> DegradedCheck{"存在 Mesh 路径且直连缺失或慢于 10 ms 以上?"}

    DegradedCheck -->|"是"| SendMesh["封装 PacketRelayForward 发往下一跳 Peer 中继"]
    DegradedCheck -->|"否"| HasDirect{"最近 45 秒内有直连认证收包?"}

    HasDirect -->|"是"| SendDirect["经最优直连传输发送 (LAN / UDP / HY2 / TCP / AnyTLS)"]
    SendDirect --> DirectErr{"发送出错?"}
    DirectErr -->|"否"| Done["发送完成"]
    DirectErr -->|"是"| FallbackMesh

    HasDirect -->|"否"| FallbackMesh{"存在可用 Peer 跳板路径?"}
    FallbackMesh -->|"是"| SendMeshFallback["经 Peer 跳板转发密文并在后台触发打洞"]
    FallbackMesh -->|"否"| SendCenter["经中心中继转发密文并在后台触发打洞"]
```

## 3. NAT 穿透与多跳兜底时序

```mermaid
sequenceDiagram
    participant NodeA as "NAT 后节点 A"
    participant Server as "中心服务器 (STUN 与兜底中继)"
    participant PeerR as "公网或圆锥型跳板节点 R"
    participant NodeB as "受限 NAT 后节点 B"

    NodeA->>Server: 1. 双端口 STUN 探测 NAT 类型并上报候选
    NodeB->>Server: 1. 探测 NAT 类型并上报候选
    Server-->>NodeA: 2. 下发已签名 NetMap 与 B 的连接提示
    Server-->>NodeB: 2. 下发已签名 NetMap 与 A 的连接提示
    NodeA->>NodeB: 3. 首包通过可用中继立即发出，避免等待
    NodeA->>Server: 4. 发起协同打洞请求 (CallMeMaybe)
    Server->>NodeB: 4. 转发打洞协调指令
    NodeA<<->>NodeB: 5. 双向并发探测与对称 NAT 邻近端口预测
    alt 打洞成功
        NodeA<<->>NodeB: 6a. 无缝切换至最优直连传输
    else 直连失败或劣化
        NodeA->>PeerR: 6b. 经由最低成本 Peer Mesh 路径转发密文
        PeerR->>NodeB: 6b. 转发端到端加密数据包
    end
```

---

[← 返回中文专题文档目录](../README.md)
