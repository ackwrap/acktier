# AckTier 去中心化组网（IPv6 优先）开发设计文档

> 本文档定义 AckTier **无中心服务器（无 VPS、无 `acktier-server`）去中心化组网模式**的完整技术架构、协议规范、边界取舍与分阶段开发计划。  
> 目标用户：**没有 VPS、不懂改光猫桥接的普通大众用户**；核心依托国内高覆盖率的**原生 IPv6**、已落地的 **12 节点标准公共 STUN 池**、**`internal/owner` 离线 Ed25519 零信任签名**与**多跳 Peer Mesh**。

---

**分支升级说明**：同一去中心化网络的节点需要配套升级。入网信标中的一次性码只对目标管理员可读；策略摘要和快照使用网络内的节点对密钥认证、加密，旧开发版不能与新帧互通。已有的已签名策略和管理员恢复包格式不变。旧开发版如果没有保存尚待审批的邀请，需要重新发码加入。

## 1. 产品策略与明确边界（硬性取舍）

为了保持架构精简、避免陷入无底洞式的分布式复杂度，先将「支持什么 / 明确不支持什么」写死为工程铁律：

| 场景 | 策略 | 路径与机制 |
| --- | --- | --- |
| **双端具备公网 IPv6**（即使双方都在光猫 SPI 防火墙后） | **第一优先级（主力路径）** | 去中心化信令交换 `[IPv6]:Port` → 双方同步出站打洞穿透光猫防火墙 → 满速 P2P 直连（UDP/HY2/AnyTLS） |
| **同局域网 / 同 Wi-Fi** | **零延迟直连** | 复用现有 L2 广播发现（`internal/daemon/nat/lan_discovery.go`）直接成网 |
| **IPv4 Cone NAT ↔ Cone NAT / 规律端口 NAT 4** | **支持（IPv4 降级路径）** | 复用现有 12 节点标准 RFC 5389 公共 STUN + 协同打洞 + `PortStep` 端口预测 |
| **纯 IPv4 ↔ 纯 IPv6，或单端 NAT 4（网内有第 3 台双栈/非 NAT 4 节点）** | **支持（网内自愈中转）** | 复用现有 `internal/daemon/mesh` 多跳 Peer 中继（`A -> 第 3 节点 -> B`，端到端加密） |
| **纯 IPv4 双 NAT 4（两端无 IPv6，且网内无第 3 台可直连节点）** | **明确不支持直连** | **不做**高封禁风险的随机端口生日攻击；精准检测并在 UI/诊断中提示原因（建议开启 IPv6、加入网内第 3 台可直连节点，或改用自建/CF/社区中继） |

### 与现有 Center 模式的关系
- **完全正交、互不破坏**：现有 `acktier-server`（Center-Managed / Trusted-Node / Cloudflare Tunnel）全部保留，节点在配置中二选一：`networkMode = "center"` 或 `networkMode = "decentralized"`。
- **组网内部虚拟地址策略**：默认仅分配虚拟 IPv4（如 `10.77.x.x`），虚拟 IPv6（Overlay `autoIPv6`）保持按需开关；**底层物理打洞走 IPv6（Underlay）与虚拟网卡内部是否分配 IPv6 完全解耦**。

---

## 2. 总体架构：三层去中心化引擎

AckTier 已具备底层加密（X25519 + AES-256-GCM）、四协议传输、多跳 Mesh、标准 STUN 与 `internal/owner` 离线验签。去中心化模式只需在其上叠加 **3 个聚焦模块**：

```mermaid
flowchart TB
    subgraph L1["1. 无服务器碰头信令层（internal/daemon/rendezvous）"]
        R1["主通道：多源公共 WSS / Nostr 信令池（TLS 443，复用 pkg/protocol/wsconn.go）"]
        R2["备援通道：局域网 L2 广播（已有） + 种子节点 --seed + 可选 DHT"]
        R3["匿名轮换 Tag + AES-256-GCM 端到端加密信标（仅 ~220B，绝不传业务数据）"]
    end

    subgraph L2["2. IPv6 优先双栈打洞引擎（internal/daemon/engine）"]
        P1["候选排序：LAN -> 稳定公网 IPv6 -> IPv4 STUN -> Peer Mesh"]
        P2["光猫 IPv6 防火墙协同打洞（双向同步出站 3 轮突发探测）"]
        P3["纯 IPv4 双 NAT 4 快速识别与清晰诊断提示"]
    end

    subgraph L3["3. 无 Center 离线签名 Gossip 层（internal/daemon/gossip）"]
        G1["单业主 Ed25519 离线签名（复用 internal/owner，单调递增 version，数学杜绝脑裂）"]
        G2["直连建链后自动比对 policy.version 并拉取完整 SignedPolicy"]
        G3["成员审批、虚拟 IP、ACL、节点吊销随高版本快照自动在全网传染"]
    end

    L1 -->|"100-300ms 交换 [IPv6]:Port + 触发打洞"| L2
    L2 -->|"1-2s 建立端到端加密 P2P 直连"| L3
```

---

## 3. 核心模块详细设计

### 3.1 无服务器碰头信令层（`internal/daemon/rendezvous`）

#### 3.1.1 为什么首选「多源公共 WSS / Nostr 信令池」为主通道？
- **零新增外部依赖**：直接复用本仓库已实现的零依赖 RFC 6455 [wsconn.go](file:///H:/tools/acktier/pkg/protocol/wsconn.go)，仅需约 150 行标准库 JSON 封装即可对接 Nostr Relay（NIP-01 `EVENT` / `REQ` / `CLOSE`）。
- **穿墙能力强**：走标准 TLS `443` 端口（HTTPS/WSS），光猫防火墙、运营商 NAT、绝大多数公司网络均放行。
- **响应快**：消息实时推送（100–300ms），足以精准协调两端同时发起 UDP/HY2 打洞（比 BitTorrent DHT 动辄 5–15 秒的收敛快一个量级）。
- **真正去中心化与防封禁**：客户端像公共 STUN 池一样维护 **8–12 个不同运营商/独立主体的免费公共 Relay**（上线前必须完成国内直连实测筛选），并支持用户自定义追加私有 Relay 地址；单节点失联自动熔断切换，不依赖任何单一机构。

#### 3.1.2 零信任加密信标规范（隐私与防重放）

每个去中心化网络在创建时，除了业主 Ed25519 密钥对（`ownerPrivKey` / `ownerPubKey`），还生成一个 32 字节随机对称密钥 `rendezvousKey`（写入加密邀请码，成员共享）。

1. **匿名轮换频道 Tag（防追踪关联）**：
   - `hourSlot = uint64(time.Now().Unix() / 3600)`
   - `channelTag = hex(HMAC-SHA256(rendezvousKey, "acktier-rdv-tag-v1:" + hourSlot)[:16])`
   - 订阅时同时订阅 `hourSlot` 与 `hourSlot-1`（覆盖整点边界 2 分钟时钟偏差）。公共 Relay 只能看到随机十六进制标签和密文，无法关联用户身份或网络拓扑。

2. **信标明文载荷（JSON/紧凑二进制，上限 1,024 字节，AES-256-GCM 加密后 Base64 发布）**：

```json
{
  "v": 1,
  "kind": "announce",          // "announce" | "punch" | "join_req" | "join_ack"
  "netId": "<ownerPubKeyHash>",
  "src": "<nodePublicKey>",
  "dst": "<targetNodeKey>",    // announce 时为空；punch / join_ack 时指定目标
  "policyVer": 12,
  "natKind": "cone",           // "open-public" | "cone" | "symmetric" | "udp-blocked"
  "portStep": 0,
  "canRelay": false,
  "eps": [                     // 严格按 IPv6 优先排序，最多 6 条
    {"p": "udp", "a": "[2409:8a00:xxxx::1]:41641", "v6": true},
    {"p": "hy2", "a": "[2409:8a00:xxxx::1]:41643", "v6": true},
    {"p": "udp", "a": "198.51.100.20:51820"}
  ],
  "ts": 1796580000,            // 校验 ±120s 窗口防重放
  "nonce": "<12B-random-hex>", // 搭配去重 LRU 缓存防重放
  "sig": "<node-ed25519-or-x25519-mac>"
}
```

3. **礼貌限频与反滥用纪律（杜绝被公共 Relay 封禁）**：
   - **绝不传业务流量**：信令层严格限定单消息 ≤ 1.5 KiB，仅允许 `announce`、`punch`、`join_req`、`join_ack` 四类控制事件。
   - **低频事件驱动**：
     - 每次仅连接池中 **2 个健康 Relay**（主/备冗余，基于 `hash(netId, dayIndex)` 确定性分散负载）；
     - 仅在冷启动、本机 IPv6 前缀/IPv4 映射变化、或稳态每 `5m + [0, 90s]` 抖动时发 1 次 `announce`；
     - `punch` 针对同一 Peer 最小间隔 `15s`，连续失败按 `15s -> 45s -> 120s` 退避；
     - 熔断器：某 Relay 连续 2 次连接/发布失败冷却 `2m -> 10m -> 30m -> 2h`。

---

### 3.2 IPv6 优先双栈打洞引擎（IPv6-First）

#### 3.2.1 本地 IPv6 候选精选策略（解决家宽多地址噪声）
Windows / Linux / macOS 开启 IPv6 隐私扩展（RFC 4941）后，单张网卡常同时挂着 3–6 个公网 IPv6（1 个稳定地址 + 多个临时/已弃用 `deprecated` 地址）。直接全上报会导致候选表臃肿、打洞发包分散：
- **过滤掉**：Link-Local（`fe80::/10`）、Loopback（`::1`）、AckTier Overlay 池地址、以及已标记 `deprecated` / 优先生命周期为 0 的过期临时地址（Linux 可从 `netlink` `IFA_F_DEPRECATED` 读，Windows 可从 `IP_ADAPTER_UNICAST_ADDRESS.PreferredLifetime` 读）。
- **优先级排序**：
  1. 稳定全局单播 IPv6（非临时地址，首选）；
  2. 有效临时全局单播 IPv6（若无稳定地址，取最新 1 个）；
  3. 每协议最多上报 **2 个公网 IPv6 候选 + 1 个 IPv4 STUN 候选 + 局域网 IPv4**。

#### 3.2.2 候选排序与分阶段探测（IPv6-First Punching）
针对广域网 Peer（非同局域网），将打洞调度调整为**两阶段快收敛**：
1. **Stage 0（0ms，同局域网快路径）**：若存在 LAN 候选，优先并行探测局域网地址。
2. **Stage 1（0–300ms，IPv6 优先打洞窗口）**：
   - 若本机 UDP/HY2 监听支持 IPv6 且对端候选含公网 IPv6：
   - 先发信令 `punch`，紧接着 **立刻只向对端公网 IPv6 候选发 3 轮突发认证 `Ping`（间隔 80ms）**，穿透双方光猫状态防火墙；
   - 一旦 IPv6 收到认证 `Pong`，直接进入直连选路（不再无谓浪费 IPv4 打洞包）。
3. **Stage 2（300ms 后，IPv4 补充与降级）**：
   - 若 300ms 内 IPv6 未通（如单端无 IPv6 或极端局端拦截 IPv6 UDP），自动对 IPv4 STUN 候选（含 Cone NAT 与规律 `PortStep` 预测）发起打洞；
   - 若两端均有可达链路，交由现有 `selector` 按实时 RTT / 抖动 / 丢包自动择优。

#### 3.2.3 纯 IPv4 双 NAT 4 快速判定与诊断透出
在 `internal/daemon/engine/diagnostics.go` 与 `StatusResponse` 中新增每个 Peer 的不可达原因码：
- 判定条件：`本端无公网 IPv6 或 对端无公网 IPv6` **且** `本端 natKind == symmetric` **且** `对端 natKind == symmetric` **且** `无可用 Peer Mesh 中继路径`。
- 行为：停止高频打洞重试（降为监听网络漫游变化），并在 Peer 状态中返回 `directBlockReason: "dual_ipv4_symmetric_nat"`，客户端 UI 直接显示可读中文提示（如：“双方均为纯 IPv4 对称 NAT 且无 IPv6，去中心化模式无法直连；请开启 IPv6 或添加一台可直连的中继节点”）。

---

### 3.3 无 Center 离线签名策略 Gossip（`internal/daemon/gossip`）

#### 3.3.1 为什么不会出现“去中心化脑裂”？
AckTier 的信任模型天然是 **单主签名、多点验证**（`internal/owner`）：
- 只有持有 `ownerPrivKey` 的管理员设备能签发 `SignedPolicy`；
- 每份 `SignedPolicy` 携带严格单调递增的 `Version` 与完整成员/ACL/路由哈希；
- 任意普通节点收到来自任意 Peer 的 `SignedPolicy` 后，只做 3 步本地校验：
  1. `owner.Verify(ownerPubKey, envelope)` 验签通过；
  2. `envelope.Version > localVersion`（严格防回滚）；
  3. 确认自身仍在获批成员列表中（若已被吊销，立即断开数据面并清除本地路由）。
- **结论**：不需要复杂的 Raft/CRDT 共识，**谁手里的签名版本号高，全网就向谁看齐**。

#### 3.3.2 节点间同步帧（复用现有已加密 P2P 通道）
在 `pkg/protocol` 新增两种轻量控制帧（仅在已认证的 X25519 加密隧道内传输，零明文暴露）：
- `PacketPolicyDigest`（~48B）：`{version uint64, digest [32]byte}` — 建链后及本地策略升级时立即发送给所有已连 Peer。
- `PacketPolicySnapshot`（分片或流式传输）：当某方发现对端 `version < localVersion` 时主动推送最新 `SignedPolicy`；对端验签落盘后，再把新版 `PacketPolicyDigest` 广播给自己的其他已连 Peer，2–3 秒内完成全网传染。
- **虚拟 IP 分配**：管理员设备批准新成员时，直接在本地 `SignedPolicy` 里为新节点分配唯一虚拟 IPv4（复用现有 `ipam` 逻辑），无需中心分配器。

---

### 3.4 普通大众 30 秒上手流程（CLI + Flutter + OpenWrt）

#### 创建网络（首台设备，自动成为管理员节点）
1. 用户点击 **「创建去中心化网络（免服务器）」**；
2. 客户端本地生成：`ownerKeyPair` + `rendezvousKey` + 本机 `nodeKeyPair` + `SignedPolicy v1`（将本机设为首个成员 `10.77.0.1`），持久化在本地 `state.json` + 独立的 `owner-key.json`（`0600` 权限，支持导出加密备份防止手机丢失）；
3. 界面展示 **邀请码 / 二维码**（`acktier-p2p://v1/...`，内含 `ownerPubKey`、`rendezvousKey`、短时一次性 `joinCode` 及管理员当前端点提示）。

#### 加入网络（第 2~N 台设备）
1. 新设备点 **「加入去中心化网络」**，粘贴邀请码或扫码；
2. 新设备连接公共信令池，发送加密 `join_req`（携带 `joinCode`、`nodeKey`、`hostname` 及本机 IPv6/STUN 端点）；
3. 管理员设备弹出通知 **「“我的笔记本”申请加入网络」**，用户点 **「批准」**（若创建邀请码时勾选了“10 分钟内免确认自动通过”，则管理员设备在线时自动批准！）；
4. 管理员本地签发 `SignedPolicy v2`（分配 `10.77.0.2`），通过信令触发 `punch` 并发回 `join_ack` → 双方 1–2 秒内穿透光猫 IPv6 防火墙直连，新设备拉取完整 `SignedPolicy v2` 完成组网！

#### 管理员设备离线后的日常运行
- 管理员设备**仅在「拉新设备 / 改 ACL / 踢人」时需要在线**；
- 一旦成员已写入 `SignedPolicy`，任意已入网设备之间日常互连**完全不需要管理员设备在线**，直接靠公共信令交换最新动态 IPv6 地址并 P2P 打洞直连。

---

## 4. 代码目录规划与单文件 ≤ 1,000 行约束

| 模块 | 新增/修改文件 | 职责 |
| --- | --- | --- |
| **信令协议** | `internal/daemon/rendezvous/provider.go`<br>`internal/daemon/rendezvous/nostr_pool.go`<br>`internal/daemon/rendezvous/crypto.go`<br>`internal/daemon/rendezvous/rendezvous_test.go` | `Provider` 接口、基于 `pkg/protocol/wsconn.go` 的零依赖 Nostr/WSS 多源信令池、熔断与礼貌限频、AES-GCM 匿名信标编解码与防重放 |
| **签名 Gossip** | `internal/daemon/gossip/sync.go`<br>`internal/daemon/gossip/admin.go`<br>`internal/daemon/gossip/gossip_test.go` | `PolicyDigest` / `PolicySnapshot` 版本扩散、本地管理员节点审批入网/分配 IP/签发新版 `SignedPolicy`、加密邀请码生成与解析 |
| **IPv6 优先打洞** | `internal/daemon/transport/ipv6_filter_*.go`<br>`internal/daemon/engine/punch_priority.go`<br>`internal/daemon/engine/decentralized.go` | 过滤过期临时 IPv6、Stage 1 IPv6 优先打洞与 300ms IPv4 补充、双纯 IPv4 NAT 4 快速失败与原因码上报、无 Center 模式生命周期接入 |
| **状态与 LocalAPI** | `internal/daemon/state/state.go`<br>`internal/daemon/localapi/decentralized.go` | 持久化 `NetworkMode` / `RendezvousKey` / `CustomRelays`；LocalAPI 暴露创建网络、生成邀请码、加入网络、审批请求接口 |
| **跨客户端 UI** | Flutter 桌面/移动端（新独立引导卡片）<br>OpenWrt LuCI（`ConfigStudio` + 引导弹窗）<br>`cmd/acktierd/p2p.go`（CLI 子命令） | 「去中心化组网（免服务器）」入口、邀请码复制/扫码、审批弹窗、双 NAT 4 不可达明确提示（中文文案统一放翻译资源文件） |

---

## 5. 分阶段实施路线与验收标准

### Phase 1：国内公共信令池实测筛选 + `internal/daemon/rendezvous`
- **前置动作**：实测筛选 **8–12 个国内无代理直连可用、支持 TLS 443 的免费公共 Nostr/WSS Relay**（按延迟、稳定性和限流阈值排序）。
- **交付**：零依赖 `rendezvous` 包 + 单元测试（模拟两节点在无 Center 环境下通过本地 mock WSS Relay 完成加密信标交换、防重放、熔断切换与礼貌限频校验）。

### Phase 2：IPv6 优先打洞 + 双纯 IPv4 NAT 4 快速识别
- **交付**：网卡过期临时 IPv6 过滤 + Stage 1 IPv6 优先打洞 + 双纯 IPv4 NAT 4 诊断原因码 `dual_ipv4_symmetric_nat` + E2E 测试（模拟双光猫 IPv6 防火墙 1–2s 穿透直连、以及双 IPv4 NAT 4 精准报原因而不无限重试）。

### Phase 3：无 Center 签名 Gossip + 本地管理员审批 + CLI 闭环
- **交付**：`internal/daemon/gossip` + `acktierd p2p init / invite / join / approve` 命令。
- **验收**：两台无 VPS 的真实机器（例如电信家宽 + 移动 5G）在不启动任何 `acktier-server` 的情况下，通过 CLI 在 30 秒内完成建网、入网、IPv6 P2P 直连 `acktierd ping` 通畅，且关闭管理员节点后其他两台已入网节点重连照常互通。

### Phase 4：跨客户端 UI 统一落地（Flutter 桌面/移动 + OpenWrt LuCI）
- **交付**：所有客户端统一上线「创建去中心化网络 / 加入网络 / 审批弹窗 / 业主密钥加密备份」，并重建全部前端产物。

---

## 6. 风险清单与应对预案

1. **管理员设备丢失导致无法再签发新成员/吊销旧设备**：
   - **应对**：创建网络时强制提示导出**密码加密的业主恢复包（`owner-recovery.json`）**，支持在任意新设备上恢复管理员身份继续递增版本号签发策略。
2. **公共 Relay 限流或个别域名国内被墙**：
   - **应对**：严格遵守礼貌发包频率（稳态 < 0.2 msg/min）；默认池内置 ≥ 8 个独立主体节点 + 熔断自动切；支持配置自定义私有 WSS Relay URL。
3. **节点时间偏差导致重放窗口误拒**：
   - **应对**：信标时间戳窗口放宽至 `±120s` 配合 12B `nonce` 内存去重集合；整点同时订阅当前与上一个 `hourSlot` 标签。
