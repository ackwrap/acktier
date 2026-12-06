# AckTier 无公网 VPS 组网与中心节点抗过载架构设计

> 本文档面向 AckTier 后续架构演进，系统性解决两个核心工程问题：
> 1. **用户没有公网 VPS（甚至没有公网 IPv4）时，如何低门槛、零/低成本完成安全异地组网？**
> 2. **面对公共 STUN 限速与海量免费用户的控制/中继流量，AckTier 的客户端探测与中心节点架构如何做到抗限速、防滥用、不被打爆？**

---

## 1. 问题本质与现有代码瓶颈拆解

在当前实现中，独立部署在公网 VPS 上的 `acktier-server` 同时承担了 **4 项职责**，且耦合在同一进程与单一网络实例内：

| 职责 | 当前实现位置 | 现状与无 VPS 场景下的瓶颈 |
| --- | --- | --- |
| **控制面与拓扑分发** | `internal/server/control` | 单实例仅服务单一 `ownerNetworkId`；客户端必须直连一个固定 HTTPS 入口注册和拉取 NetMap（尽管已支持 `internal/daemon/ctrlproxy` 借道同网节点代理控制面）。 |
| **NAT / 端点探测** | `internal/daemon/nat/detector.go`、`internal/daemon/engine/connectivity.go`、`internal/server/relay/nat_probe.go` | 优先探测中心提供的主备地址。中心只提供 HTTP 或其 UDP 探测连续失败时，节点可通过公共 STUN 的标准 Binding 响应获取公网映射。公共 STUN 不转发隧道流量，也不保证两端能直连。 |
| **保底数据中继** | `internal/server/relay/relay.go` | 与控制面共用同一二进制进程；目前只有单连接缓冲上限（`relaySendQueueBytes = 4 MiB`）与全局握手并发上限（`defaultMaxRelayPreAuthConns = 128`），**尚无按节点/按网络令牌桶限速、无信令/数据优先级隔离、无多租户配额**。 |
| **策略信任根** | `internal/owner`、`internal/server/control` | **这是 AckTier 最大的先天优势**：`Trusted-Node` 模式已将 Ed25519 策略签发权完全下沉至用户自有设备，Center 在该模式下本就是「零信任哑管道」，天然适合演进为公共多租户协调器或无 Center 同步。 |

### 网络物理底线（不可绕过的事实）

在进入方案前，必须明确传输层硬约束：

- **两端至少有一端具备公网 IPv4 / 公网 IPv6 / Cone NAT（非双对称 NAT）**：通过信令交换 + STUN 探测 + `CallMeMaybe` 协同打洞，**可完全不经过任何 VPS 实现高速 P2P 直连**。
- **两端均为严格对称 NAT（Symmetric NAT）且无可用公网 IPv6**：从 IP/NAT 协议原理上，**不可能不经过第三台公网可达节点实现直连**；此时必须依赖「自建轻量中继 / 家庭 IPv6 节点 / 社区共享中继 / 官方限速保底中继 / HTTP 隧道中继」之一兜底。

---

## 2. 三大「无公网 VPS」组网模式总览

为覆盖不同用户群体（普通小白、家庭软路由玩家、极客纯去中心化），架构规划为 **三种互补模式**，共用同一套 `internal/owner` 零信任签名与端到端加密协议：

```mermaid
flowchart TB
    subgraph ModeA["模式 A：家宽自托管（零 VPS、私有控制面）"]
        A1["OpenWrt / NAS / PC 内嵌轻量化 Center"]
        A2["暴露方式：公网 IPv6 DDNS 或 Cloudflare Tunnel"]
        A3["数据面：公共 STUN 池 + Peer 互助反射 -> P2P 直连"]
        A1 --> A2 --> A3
    end

    subgraph ModeB["模式 B：零信任公共协调器（零门槛、装完即用）"]
        B1["多租户 Control Plane（只存密文/签名快照）"]
        B2["用户首台设备自动成为 Trusted-Node（私钥本地保存）"]
        B3["独立 STUN Edge + 分级限速 Relay 集群（优先 P2P/自建中继）"]
        B1 --> B2 --> B3
    end

    subgraph ModeC["模式 C：无 Center 种子节点 + Gossip（完全 Serverless）"]
        C1["任意公网 IPv6 / 局域网节点作为 Seed"]
        C2["节点间交换 Trusted-Node 离线签名快照 + 端点表"]
        C3["复用 ctrlproxy 转发与 L2/mDNS 自动发现"]
        C1 --> C2 --> C3
    end
```

### 模式 A：家庭设备内嵌 Center + IPv6 DDNS / Cloudflare Tunnel（近期最易落地）

- **目标用户**：有 OpenWrt 软路由、NAS、树莓派或常开电脑，但不想租 VPS。
- **核心架构**：
  1. **内嵌轻量化 Center**：在 `acktierd` / OpenWrt 中提供「本机托管协调模式」（复用 `internal/server/control` 与 SQLite，单进程零额外安装），直接以 `Trusted-Node` 模式运行。
  2. **双路控制面暴露**：
     - **优先公网 IPv6 + DDNS**：国内家宽/移动网络 IPv6 普及率高，路由器仅需放行单个 TCP/HTTPS 端口（以及可选 UDP 端口），配合动态 DNS 自动更新 `AAAA` 记录。
     - **兜底 Cloudflare Tunnel / 免费反向代理**：纯 HTTPS 出站反代，无需公网 IP、无需路由器端口映射；控制面 JSON/NDJSON 流量极小（单节点稳态仅数 KB/min），且 AckTier 的 Center Relay 走 HTTP/WebSocket Upgrade，可在双对称 NAT 极端情况下作为应急中继。
  3. **数据面解耦**：客户端启用「公共 STUN 池 + Peer 互助反射」，P2P 直连流量**绝不经过 Cloudflare Tunnel**，完全跑满家宽上下行。
  4. **IPv6 前缀变更自愈**：客户端对 Center 域名启用短 TTL 重解析（重连时强制刷新 DNS，不永久缓存旧 AAAA），并在 `netmon.go` 检测到本地 IPv6 前缀变更时自动触发重新上报候选地址。

### 模式 B：零信任多租户公共协调器 + 独立中继集群（规模化普及的核心）

- **目标用户**：没有任何服务器/软路由的普通桌面、手机与跨网办公用户，希望像 Tailscale 一样「安装即组网」。
- **零信任安全基石（AckTier 核心差异化）**：
  - 公共 Center **强制运行在 `Trusted-Node` 模式**（禁止 Center-Managed 托管私钥）。
  - 用户首次创建网络时，本机客户端在本地生成业主 Ed25519 密钥对，并向公共 Center 注册一个仅包含公钥哈希的 `network_id` 命名空间。
  - 公共 Center **无法签发新成员、无法修改 ACL、无法伪造路由、无法解密业务载荷**；即便公共 Center 整台被攻陷，攻击者能看到的也只是密文元数据和节点公网 IP。
- **物理四面分离**（详见第 4 节）：Control、STUN Edge、Relay Data Plane 与社区中继池彻底拆离，防止中继带宽拖垮控制面。

### 模式 C：无 Center 种子节点 + Gossip 签名同步（完全去中心化）

- **目标用户**：纯内网、离线隔离网、或已有至少一台公网 IPv6/静态地址节点且不愿依赖任何外部协调器的高级用户。
- **工作机制**：
  1. **信任锚初始化**：首个节点初始化本地 `owner` 密钥并导出 `trust.json` + 初始签名的 `SignedPolicy`（包含已批准成员公钥列表与子网/ACL）。
  2. **种子引导（Seed Bootstrap）**：新节点启动时传入 `--seed <peer-addr>`（支持域名、IPv6、局域网 L2 广播发现）及 `trust.json`。
  3. **Gossip 同步状态**：节点建立常规 X25519 加密通道后，新增两类控制帧：
     - `GossipPolicySync`：比较 `policy.version`，版本低的一方向高的一方拉取完整 `SignedPolicy` 并用本地固定 `owner` 公钥独立验签（防篡改、防回滚）。
     - `GossipEndpointAnnounce`：周期泛洪各节点最新的已签时间戳端点表（`nodeKey + endpoints + canRelay + timestamp + sig`），TTL 限制跳数（≤ 4 跳），防环路与旧消息重放。
  4. **天然复用**：AckTier 已具备 `internal/owner` 离线验签、`internal/daemon/mesh` 多跳 Dijkstra 路由与 `internal/daemon/ctrlproxy` 借道转发，模式 C 可在现有原语之上平滑演进。

---

## 3. 公共 STUN 抗限速与去中心化 NAT 探测架构

当前实现由 `acktier-server` 启动独立的 `cloudflared` 子进程。Named Tunnel 需要令牌和公网域名（CLI 使用 `-public-host`）；自定义可执行文件路径只能通过中心启动参数 `-cf-cloudflared-bin` 指定。Quick Tunnel 的临时入口在进程退出后失效，重新应用配置会申请新的 URL。

节点按实际监听套接字的地址族公布本地候选。双栈 UDP 套接字优先使用 STUN 域名的 A 记录获取 IPv4 映射；无可用 A 记录或 IPv4 写入立即失败（例如没有路由）时，再尝试 AAAA。IPv6-only 套接字直接使用 AAAA。两族映射分别保存并通告，NAT 分类和端口步长不会混用两个地址族的观测。出现 IPv6 候选不代表公网直连已验证。`acknet.Server` 和独立节点均支持公共 STUN 回退；SDK 可设置 `DisablePublicSTUNFallback` 关闭，或通过 `PublicSTUNServers` 替换默认池。

原生公网 IPv6 不需要地址转换，但光猫或路由器仍可能拦截未经请求的入站 UDP。两端可通过中心信令交换 IPv6 端点，再从各自的数据套接字向对方发起 UDP 探测。若防火墙允许匹配出站会话的回包，就有机会建立直连；只有收到与协调探测匹配的认证 Pong，节点才将打洞标记为 `verified`。若策略连匹配回包也拦截，仍需中继。

公共 STUN（如 Cloudflare、Google、运营商/厂商 STUN）免费且无 SLA，高频探测极易触发**单 IP 限速、静默丢包、域名漂移或不支持 RFC 5780**。因此不能简单把 `STUNAddr` 替换成某个公共域名，必须从协议、调度和自愈三层重构 `internal/daemon/nat`。

### 3.1 双协议探测引擎（原生 `NATProbe` + 标准 RFC 5389/8489 STUN）

| 能力 | AckTier 原生 `NATProbe`（已有） | 标准 RFC 5389/8489 STUN（新增） |
| --- | --- | --- |
| 适用对象 | 自建 `acktier-server`、公网 AckTier Peer | 第三方公共 STUN（`stun.cloudflare.com:3478` 等） |
| 报文格式 | `pkg/protocol` 固定短帧 + HMAC Cookie | 20 字节 STUN Header（Magic Cookie `0x2112A442`）+ `XOR-MAPPED-ADDRESS`（回退 `MAPPED-ADDRESS`） |
| 过滤行为检测（RFC 5780） | 支持（`NATProbeChangePort` / `NATProbeChangeAddress`） | 绝大多数公共 STUN 不支持，**自动降级跳过**，不阻塞主流程 |
| Cone vs Symmetric 判定 | 主/备端口映射比对 | **向池中两个不同公网 IP 的公共 STUN 各发 1 个 Binding Request**，同源 Socket 映射端口相同 = `Cone`，不同 = `Symmetric`（并计算 `PortStep`） |

> 复用现有端口：标准 STUN Binding Request 必须**从 AckTier UDP 业务监听同一个 `net.PacketConn` 发出**（在 `transport/udp.go` 收包分发路径通过首字节/Magic Cookie `0x2112A442` 识别 STUN 响应并路由到 `nat.Detector`），否则测出的映射端口无法用于实际打洞。

### 3.2 防止触发公共 STUN 限速的 5 项客户端纪律

1. **严格事件驱动 + 指数退避长 TTL（绝不高频轮询）**
   - **仅在以下时机主动探测公共 STUN**：
     1. 守护进程冷启动；
     2. `internal/daemon/nat/netmon.go` 监测到物理网卡/默认网关/本地 IP 变更（漫游）；
     3. 本地 UDP 监听端口重建或连续打洞失败且上次观测距今 > 60s；
     4. 稳态后台刷新周期为 **5 分钟 + [0, 90s] 抖动**。手动 NetCheck 可跳过稳态缓存，但与后台共享公共 STUN 的 **15 秒最短重试间隔**和各服务器的失败冷却。
   - **单次探测预算硬上限**：每次 NAT 刷新最多发出 **2 个探测包**（主/备各 1 个），超时 800ms 最多重试 1 次（切换至池中下一节点，绝不原地狂刷同一公共 STUN）。
   - **NAT 映射保活严禁使用公共 STUN**：UDP NAT 映射表续期（通常 20–30s 一次）只走**已直连 Peer 的心跳包**或**己方控制/中继心跳**，绝对不向第三方公共 STUN 发 keepalive。

2. **多源 STUN 池 + 确定性分片 + 熔断器（Circuit Breaker）**
   - 客户端维护有序分级池（按优先级回退）：
     1. **Tier 0**：用户显式配置或 Center 下发的自有 `NATProbe` / STUN 地址；
     2. **Tier 1**：同网内带公网 IP 的在线 AckTier Peer（零外部依赖、零限速风险，详见 3.3）；
     3. **Tier 2**：内置多厂商公共 STUN 池（国内低延迟首选：`stun.douyucdn.cn:18000`、`stun.chat.bilibili.com:3478`、`stun.miwifi.com:3478`、`stun.hitv.com:3478`；国际多厂商备选：`stun.cloudflare.com:3478`、`stun.telnyx.com:3478`、`global.stun.twilio.com:3478`、`stun.freeswitch.org:3478`、`stun.sipthor.net:3478`、`stunserver2025.stunprotocol.org:3478`、`stun.nextcloud.com:443`、`stun.sipgate.net:3478`，避免把全部客户端流量压向同一家）。
   - **确定性一致性哈希选主备**：基于 `hash(nodeKey, dayIndex)` 从 Tier 2 池中挑选 2 个不同 ASN/域名的主备节点，使数万台客户端自然均匀分散到不同公共服务商。
   - **单节点熔断**：任一 STUN 节点连续 2 次超时或返回 `438/420/500` 错误，立即标记冷却（退避 `2m -> 10m -> 30m -> 2h`），自动切到池中下一个健康节点。

3. **Peer 互助反射（Zero-STUN 自愈机制，关键设计！）**
   - 只要本节点通过 UDP 与**任意一台同网 Peer**（特别是带公网 IP 或已建链的节点）通信，对端在常规握手响应或周期 Pong 帧中附带一个 **6/18 字节的 `ObservedAddr` 字段**（即对端 `ReadFrom` 看到的源公网 `IP:Port`）。
   - **效果**：
     - 一旦网络里存在 ≥ 2 个不同公网 IP 的在线 Peer（或 1 个公网 Peer + 1 个公网 Relay），节点直接通过 Peer 互助反射就能实时拿到自己的公网映射地址、判定 Cone/Symmetric，甚至感知 NAT 端口变化；
     - **完全不再需要访问任何第三方公共 STUN**，彻底免疫公共 STUN 限速与封禁。

4. **双栈独立探测与退化容错**
   - 若本机已具备全局单播公网 IPv6（非 `fe80::/10`、非 `fc00::/7`、非 overlay 池），直接将本地 IPv6 监听端口作为最高优先级候选地址上报，不等待 IPv4 STUN 完成即可尝试直连。
   - 即使所有公共 STUN 全部不可达，依然保留 UPnP/NAT-PMP 映射、局域网 L2 发现、IPv6 直连以及 Relay 通道，绝不阻塞节点上线。

5. **自建 STUN Edge 防反射与防刷保护（面向公共部署）**
   - 当我们自己提供公共 `acktier-stun`（兼容 RFC 5389 + 原生 `NATProbe`）时：
     - **反 DDoS 放大铁律**：任何响应包字节数**严格 ≤ 请求包字节数**（丢弃畸形超短包；`NATProbe` 响应复用请求等长缓冲），杜绝成为 UDP 反射放大器。
     - **两级无锁令牌桶**：
       - 单源 IP：`rate = 0.25 req/s`（每 4 秒 1 个），`burst = 6`；
       - 单 `/24`（IPv4）或 `/56`（IPv6）聚合桶：`rate = 20 req/s`，`burst = 60`（兼容企业大 NAT 出口同时掉线重连，又挡住单网段洪水）；
       - 全局硬上限：`globalMaxPPS`（按单核 50k–100k PPS 配置），超限直接内核/收包循环丢弃，不打印日志防刷盘。
     - **无状态地址校验**：沿用 `internal/server/relay/nat_probe.go` 现有的 30 秒滑动 `HMAC-SHA256` Cookie，阻止伪造源 IP 滥用 `ChangePort/ChangeAddress` 反射探测。

---

## 4. 中心节点抗打爆架构与多层限流隔离方案

当 AckTier 向无 VPS 用户开放**公共协调器 / 保底中继**时，最危险的不是控制面，而是**被当成免费高速中转 / 免费 VPN 出口 / 恶意注册刷爆数据库**。架构上必须坚持 **「四面解耦 + 零信任 + 严控中继 + 优先直连」** 原则。

### 4.1 四面解耦拓扑（Control / STUN / Relay / Community 分离）

```mermaid
flowchart LR
    NodeA["客户端 A（NAT 后）"]
    NodeB["客户端 B（NAT 后）"]
    PeerR["用户自建 / 社区共享 Peer 中继"]

    subgraph ControlCluster["1. 控制面集群（acktier-control，极轻）"]
        CP["HTTPS API + NDJSON NetMap 流\n按 network_id 多租户隔离\n签发短期 Relay Ticket（TTL 15m）"]
    end

    subgraph STUNCluster["2. 无状态 STUN 边缘（acktier-stun）"]
        STUN["UDP 3478/3479\nRFC 5389 + NATProbe\nIP & /24 令牌桶"]
    end

    subgraph RelayCluster["3. 独立中继集群（acktier-relay，按地域扩展）"]
        R1["华东 / 香港 / 新加坡 / 美西 Edge Relay\n仅凭 Ticket 验签转发密文帧\n不连控制面 DB"]
    end

    NodeA <-->|"1) 注册 / NetMap / 打洞信令（KB/min）"| CP
    NodeB <-->|"1) 注册 / NetMap / 打洞信令（KB/min）"| CP
    NodeA -.->|"2) 事件驱动 NAT 探测"| STUN
    NodeA <==>|"3a) 首选：P2P 四协议直连（不经中心）"| NodeB
    NodeA <==>|"3b) 次选：自建 / 社区多跳 Peer 中继"| PeerR <==> NodeB
    NodeA -.->|"3c) 最终兜底：限速公共 Relay（带 Ticket）"| R1 -.-> NodeB
```

**解耦带来的 4 个核心收益**：
1. **控制面永不被大流量拖死**：即使某地域公共中继被打满 100% 带宽，Control Plane 的 CPU/带宽依然不到 5%，全网节点仍能正常拉取 NetMap、交换打洞信令并升级为 P2P 直连。
2. **中继节点完全无状态、不碰 SQLite**：Control Plane 在 NetMap 中下发区域中继列表与短期签名的 **Relay Ticket**（见 4.2）；Relay 节点只需用内存里的 Control 公钥本地验票即可放行连接，横向加一台 Relay 机器无需同步数据库。
3. **跨网安全隔离**：Relay Ticket 内嵌 `network_id` 与 `node_key`，Relay 转发帧时强制校验 `src.network_id == dst.network_id`，物理杜绝跨租户串包与越权探测。
4. **控制面可独立演进存储**：单网络自托管仍保持零依赖 SQLite；公共多租户模式可切换为 PostgreSQL（或按 `network_id` 分片 SQLite + 内存热缓存），且因所有策略已是签名的不可变二进制快照，读路径可 100% 走内存缓存。

### 4.2 短期中继通行票据（Relay Ticket）设计

为避免 Relay 回调 Control 鉴权，并精确下发每个租户的限速配额，Control Plane 在 NetMap 响应中随节点签发短期票据（Ed25519 签名，有效期 15 分钟，续租随 NetMap Keepalive 自动刷新）：

```json
{
  "ver": 1,
  "networkId": "a7f3...9c21",
  "nodeKey": "nodekey:...",
  "tier": "free",
  "regionHint": "ap-east",
  "limits": {
    "rateKbps": 1024,
    "burstKB": 256,
    "maxPps": 400,
    "allowExitRelay": false
  },
  "issuedAt": 1796572800,
  "expiresAt": 1796573700
}
```

- Relay 收到 `Bind` 握手后，只需一次本地 Ed25519 验签（~30µs），立即提取 `networkId` 和 `limits` 初始化该会话的限速器，零外部 RPC 依赖。
- 若用户升级自建中继或付费带宽包，只需 Control 下发新的 `limits` 票据，Relay 无需重启即可生效。

### 4.3 多层防打爆与限流体系（L1 → L4 纵深防御）

#### L1：边缘接入与控制面防洪
| 防护对象 | 限流维度 | 建议默认阈值（公共免费实例） | 超限动作 |
| --- | --- | --- | --- |
| **节点注册 / 入网申请** | 单 IP + 全局 + PoW | 单 IP `5 次/分钟`；未带有效邀请码需完成轻量 Hashcash PoW（~50ms 客户端计算） | 返回 `429 Too Many Requests` + `Retry-After` |
| **NetMap 长连接** | 单 `nodeKey` / 单 IP | 单 `nodeKey` 仅允许 1 条活跃流（新连接踢旧连接）；单 IP 最多 64 条（兼容企业大 NAT） | 拒绝多余连接 |
| **端点更新上报** | 单 `nodeKey` | `burst = 4, rate = 1 次 / 5s`（抖动变更合并去重） | 合并丢弃，返回 `202` |
| **Relay 握手（Pre-Auth）** | 单 IP + 全局 | 全局 `defaultMaxRelayPreAuthConns = 128`（已有），**新增单 IP 并发 ≤ 4**，握手超时 `5s` | 立即关闭 TCP/TLS |
| **STUN / NATProbe** | 单 IP / `/24` / 全局 | 单 IP `0.25/s (burst 6)`；`/24` `20/s (burst 60)`；全局 `maxPPS` | 静默丢弃（无日志放大） |

#### L2：多租户业务配额与「禁止免费中继当出口」硬规则

| 配额项 | 公共免费层（Free Tier） | 说明与防滥用逻辑 |
| --- | --- | --- |
| **单网络最大节点数** | `20` 台在线 / `30` 台总计 | 防止单人批量注册数百僵尸节点占用内存与广播扇出。 |
| **单节点中继带宽** | `1–2 Mbps`（突发 `256–512 KB`） | 足以流畅跑 SSH、远程桌面、小型 API 与信令，但无力跑 PT/4K 视频拖垮机房。 |
| **单网络总中继带宽** | `4–5 Mbps`（共享桶） | 防止同一 `network_id` 开 20 台机器并发白嫖 `20 × 2 = 40 Mbps`。 |
| **单节点/网络月度中继流量** | 软顶 `10 GB/月` -> 降速至 `128 Kbps` | 绝不粗暴断网（保证 SSH 运维和打洞信令永远通），只把超额流量降到运维级低速。 |
| **ExitNode 出口流量策略（硬规则）** | **禁止通过官方公共 Relay 转发出口公网流量** | 节点在出口转发前检查下一跳路径：若当前通往 ExitNode 的链路是官方公共 Relay（`allowExitRelay == false`），拒绝走该路径转发 `0.0.0.0/0` / `::/0` 流量，并明确提示用户「需 P2P 直连或自建中继节点」。这是**防止公共中继被当成免费机场打爆的最关键防线**。 |

#### L3：Relay 双优先级队列与动态水线降级（核心工程细节）

当前 `internal/server/relay/relay.go` 每个 `clientSession` 只有一条 `sendCh`（4 MiB）。在限速场景下，如果大文件传输塞满队列，会导致 **打洞信令（`CallMeMaybe`）、加密握手包与 `ctrlproxy` 控制代理帧一起丢包**，陷入「越限速 -> 越打不通 P2P -> 越依赖中继」的死循环！

因此必须改造 `clientSession` 为 **双队列 + 令牌桶整形 + 动态水位熔断**：

```mermaid
flowchart LR
    In["收到加密转发帧"] --> Classify{"按帧类型/大小分类\n(Wire Header Flag)"}
    Classify -->|"高优先级：Handshake / CallMeMaybe\nCtrlProxy / Keepalive (<= 512B)"| HiQ["ctrlSendCh\n(独立小配额 64 Kbps，严禁被业务塞满)"]
    Classify -->|"普通优先级：业务数据包"| Bucket{"三级令牌桶判定\n1. Node Bucket\n2. Network Bucket\n3. Global Watermark"}
    Bucket -->|"通过"| LoQ["dataSendCh\n(有界队列 512 KB，满时 Head-Drop/CoDel)"]
    Bucket -->|"超限"| Drop["丢弃并递增限速统计\n(绝不阻塞读循环)"]
    HiQ --> Writer["单连接 Writer 严格优先排空 HiQ\n再发送 LoQ"]
    LoQ --> Writer
```

**全局带宽三级水位自保护（Global Watermark Shedding）**：
- **< 75%（绿色常态）**：各节点按 Ticket 额定速率（如 1–2 Mbps）正常转发。
- **75% – 90%（黄色公平压缩）**：启动 **Fair-Share 弹性压速**——仅对当前吞吐高于 `256 Kbps` 的重度会话按比例下调令牌填充率（如降为额定的 30%–50%）；低速交互会话（SSH、打洞信令、控制面代理）**完全不受影响**。
- **> 95%（红色过载保护）**：
  - 高优先级 `ctrlSendCh` 继续放行（保证全网节点能继续尝试 P2P 打洞逃离中继）；
  - 普通数据面统一压至 `128 Kbps` 保底速率；
  - 对新发起的纯数据 Relay 绑定返回 `RELAY_OVERLOADED` 及备用区域/社区中继列表，引导客户端自动分流。

#### L4：强制「中继升直连」与空闲休眠释放

为了把中心中继的长期连接与带宽占用降到最低，客户端必须内置**反粘性策略（Anti-Relay-Stickiness）**：
1. **路径打分惩罚**：在四协议选路引擎中，给「官方公共 Relay」路径附加固定 RTT 惩罚（例如 `+150ms` 等效开销），只要 P2P 直连或用户自建 `canRelay` 节点可达，无条件切离公共 Relay。
2. **周期主动升级（Relay-to-Direct Upgrade）**：当某对 Peer 处于官方公共 Relay 状态时，客户端每 `45s -> 90s -> 180s`（指数退避，有网络变化立即重置）重新发起一次 `CallMeMaybe` + 端口预测打洞尝试。
3. **按需建链 & 空闲自动断开**：
   - 当某台节点的所有活跃 Peer 均已 P2P 直连（或无流量）超过 **3 分钟**时，自动断开与公共 Relay 的数据流 TCP 连接（仅保留 Control Plane 的极轻 NDJSON 长连接用于接收新打洞通知）。
   - 仅当需要打洞协助或直连断链兜底时才按需重连公共 Relay，使公共 Relay 集群的常驻并发连接数下降 **70%–90%**。

---

## 5. 社区共享中继节点池（把带宽成本社会化分摊）

借鉴 EasyTier / Tor / Headscale 的生态思路，允许拥有闲置带宽或公网 IPv6/VPS 的用户自愿贡献**纯密文转发中继**：

- **安全前提**：共享中继**不加入任何用户的 Mesh 网络、不拥有任何网络密钥、看不到明文**，只作为无状态的 `acktier-relay`（或开启 `--public-relay-share` 的节点）转发端到端加密帧。
- **贡献者自主可控**：通过已有的 `maxRelayMbps` + 新增 `publicRelayDailyGB` / `publicRelayMaxConns` 严格封顶自身带宽与月流量，且在 `acktierd` 内置低优先级 QoS，不抢占贡献者自己网络的带宽。
- **健康探测与防作恶**：Control Plane 定期对注册的社区中继做连通性/丢包探活；客户端自身始终执行端到端 AES-256-GCM 认证加密与重放保护，恶意中继最多只能丢包（触发客户端自动拉黑并切换其他中继），无法窃听或篡改数据。

---

## 6. 代码落点映射与分阶段实施路线图

为保持单文件 ≤ 1,000 行的仓库规范且不破坏现有自托管部署的兼容性，建议分 **4 个阶段** 渐进落地：

### Phase 1：公共 STUN 兼容 + Peer 互助反射 + 家宽自托管优化（零 VPS 立竿见影）
- **新增/修改包**：
  - `pkg/protocol/stun.go`（新）：极简 RFC 5389/8489 STUN Binding 编解码（`XOR-MAPPED-ADDRESS` + `MAPPED-ADDRESS`）。
  - `internal/daemon/nat/stun_pool.go`（新）：多源 STUN 分级池、一致性哈希选主备、熔断退避与事件驱动预算控制器。
  - `internal/daemon/engine/connectivity.go`、`internal/daemon/transport/udp.go`：UDP 同端口复用 STUN 收发 + Peer 握手/Pong 附带 `ObservedAddr` 实现 Zero-STUN 自愈。
  - `internal/server/relay/nat_probe.go`：补齐源 IP + `/24` 令牌桶与无放大约束。
- **验证目标**：将 `acktier-server` 挂在 Cloudflare Tunnel（禁用自带 `-stun= -stun-alt=`）后，两台家宽 NAT 节点依然能通过公共 STUN / Peer 反射成功打洞直连。

### Phase 2：中继双优先级队列、令牌桶限速与出口禁走公共中继
- **新增/修改包**：
  - `internal/server/relay/limiter.go`（新）：Node / Network / Global 三级令牌桶 + 75%/90%/95% 水位 Fair-Share 控制器 + Pre-Auth 单 IP 并发限制。
  - `internal/server/relay/relay.go`：拆分 `ctrlSendCh` / `dataSendCh`，保障握手与 `CallMeMaybe` 永不被大流量饿死。
  - `internal/daemon/engine/exit_node.go`、`internal/daemon/engine/router.go`：对 `allowExitRelay == false` 的公共中继禁止转发出口公网流量，并在状态中给出清晰提示（与跨客户端 UI 同步）。
  - `internal/daemon/engine/relay_idle.go`（新）：全直连空闲自动释放公共中继连接、按需重连与周期升级直连。
- **验证目标**：压测单节点跑满带宽时，同机 SSH 与其他节点 `CallMeMaybe` 打洞延迟 < 30ms；公共中继总水位达到 95% 时控制面零超时。

### Phase 3：内置轻量化 Center 模式 + 多租户零信任公共协调器
- **新增/修改包**：
  - `internal/server/control/multitenant.go`（新）：按 `network_id` 隔离的零信任多租户路由与存储（强制 `Trusted-Node` 模式）、注册 PoW/邀请码前置、签发短期 Relay Ticket。
  - `cmd/acktier-relay/`（新）：可独立水平扩展的无状态中继节点二进制，仅验证 Relay Ticket 转发。
  - `cmd/acktierd` + OpenWrt / Flutter UI：可选「本机托管轻量 Center」开关（方便家宽 IPv6 / 软路由一键建网，无需额外安装 `acktier-server`）。

### Phase 4：无 Center 种子节点 + 签名快照 Gossip 模式
- **新增/修改包**：
  - `internal/daemon/gossip/`（新）：基于 `internal/owner` 离线验签的 `SignedPolicy` 版本扩散与带签名时间戳的端点表泛洪，支持 `--seed` 与局域网 L2 自动成网。

---

## 7. 关键安全与稳定性验收清单（上线前必检）

1. **零信任底线**：公共协调器与公共/社区中继均**不持有**任何网络的业主私钥与节点私钥；篡改 NetMap 成员或 ACL 必须被节点 `internal/owner` 验签拒绝。
2. **STUN 礼貌性**：稳态单节点对第三方公共 STUN 的平均请求频率 **< 0.5 req/min**；断网/漫游风暴下因熔断与退避不会形成对单一公共 STUN 的重试洪峰。
3. **中继防放大与防饿死**：UDP STUN 响应包严格 ≤ 请求包；Relay 在 100% 限速打满场景下，控制代理帧与打洞信令丢包率 **< 1%**。
4. **成本可控**：免费公共中继禁止承载 ExitNode 公网出口流量，且 P2P 直连成功后 3 分钟内自动休眠释放长连接。
