# AckTier Server 多租户与 PostgreSQL 存储抽离架构规划文档

> 本文档基于对 `acktier-server`、`internal/server/{store,control,relay,ipam,acl}`、`internal/owner`、`acktierd` 客户端、`apps/acktier`（Flutter）与 `web/admin` 的全量代码审计，定义 **单中心多租户（Multi-Tenancy）** 与 **可插拔存储层（SQLite + PostgreSQL 双后端）** 的完整技术方案、安全隔离红线与分阶段落地计划。
>
> **核心原则**：
> 1. **向后兼容单租户**：现有单租户部署（`-data ./data/center/server.sqlite`）自动映射为 `tenant_id = "default"`，零配置升级，不破坏现有单租户行为与已部署客户端；
> 2. **先解耦“热态/冷态”，再切 PostgreSQL**：先把占 95%+ 写压力的心跳/在线状态从关系型数据库剥离到内存热态层，避免把 SQLite 的写放大问题原样搬进 PostgreSQL；
> 3. **安全隔离默认写死在存储层与中继层**：禁止仅靠 Handler 鉴权兜底，所有查询、转发、签名、配额均强制携带 `tenant_id` 边界。

---

## 1. 现状代码审计：当前单租户耦合点与瓶颈清单

### 1.1 单租户硬编码点（为什么不能“加个字段就完事”）

| 层级 | 关键文件 | 当前单租户假设 | 多租户改造必做项 |
| --- | --- | --- | --- |
| **进程启动** | `cmd/acktier-server/main.go`, `center_node.go` | 单 `-data`、单 `managed-signer.json`、单 `adminPassword`、单 `centerNode` 宿主 TUN | 引入平台配置与 `-db-driver`/`-db-dsn`；多租户模式默认禁用 `-center-node`（或仅绑定到指定管理租户） |
| **存储引擎** | `internal/server/store/store.go`, `sqlite.go`, `sqlite_rows.go` | 单 `FileStore.mu` 全局大锁 + SQLite `locking_mode(EXCLUSIVE)` + `MaxOpenConns(1)`；全表无 `tenant_id`；`nodes` 对 `machine_key`/`node_key`/`name` 全局唯一 | 抽离 `PlatformStore` + `TenantStore` 接口；全表复合主键以 `tenant_id` 为前导列；SQLite 切 WAL，新增 PostgreSQL 后端 |
| **控制面运行时** | `internal/server/control/server.go`, `map_stream.go`, `managed_owner.go` | `subscribers`、`nodeSubscribers`、`offlineTimers`、`revision`、`ipam`、`managedOwnerSigner` 全挂在全局 `control.Server` 上；`broadcastTopologyChange()` 向全服推送 | 拆出按 `tenant_id` 隔离的 `TenantRuntime`（独立订阅表、独立拓扑修订号、独立广播合并、独立配额与续签调度） |
| **中继转发面** | `internal/server/relay/relay.go` | `sessions` 为全局 `map[PublicKey]*clientSession`；`PacketRelayForward` 只校验 `src == nodeKey`，**未校验 `src` 与 `dst` 同属一个租户** | 会话键改为 `(tenantID, nodeKey)`，转发强制校验 `src.tenantID == dst.tenantID`，按租户隔离连接数与带宽统计 |
| **控制台与鉴权** | `control/web_admin.go`, `web_session.go`, `web/admin/src/*` | 单密码登录、无用户/角色模型；`session.ownerMode` / `setupPending` 为全局布尔；`CloudflareTunnelPanel` 混在 `SecurityView` 中 | 拆分 **Super-Admin（平台运维）** 与 **Tenant-Admin（租户管理员）** 两级 RBAC；重构 `/admin/api/*` 路径与前端租户上下文 |
| **天然可复用的模块** | `internal/owner/*`, `internal/server/acl/*`, `internal/server/ipam/*` | `owner.Trust.NetworkID()` 已是全局唯一网络指纹；`acl` 为纯函数无全局状态；`ipam.Allocator` 可按租户实例化；`Register/Heartbeat/MapStream` 线协议已携带 `OwnerNetworkID` | 直接复用，无需改核心密码学与 ACL 编译引擎 |

### 1.2 数据库扛不住的真正原因（性能与锁审计）

实测审计 `internal/server/store` 与 `control` 后，发现当前数据库压力并非单纯来自“SQLite 性能差”，而是 **4 个架构级写放大/锁竞争问题**：

1. **心跳热写风暴（最大瓶颈）**：`control/server.go` 每 `hbPersistWindow = 30s` 以及任意端点/NAT/链路延迟变动（>20%）都调用 `store.UpdateAuthenticatedNode`，获取全局 `FileStore.mu.Lock()`，序列化整条 `StoredNode` JSON 并执行一次 `synchronous(FULL)` 的 SQLite `fsync` 事务。1,000 台节点仅基线就会制造 ≥33 次/秒全库串行 `fsync`，漫游抖动时直接雪崩。
2. **持通信锁写磁盘（严重锁反转）**：`control/map_stream.go` 在持有 `s.subMu.Lock()` 的情况下调用 `store.UpdateAuthenticatedNode` 持久化 `Online` / `LastSeen` / `ControlViaRelay`，导致磁盘 I/O 卡死全服流连接与广播——**而 `sqlite_validate.go:32` 在每次重启时又会把所有节点的 `Online` 重置为 `false`**，这批写库完全是白做的！
3. **`AuthenticateNode` O(N) 线性扫描**：每次心跳、每次 `/relay` 升级、以及每条 `/api/v1/node/map/stream` 每 20 秒的 keepalive 都会调用 `AuthenticateNode`，而它目前在 `s.mu.RLock()` 下对节点表做 O(N) 遍历（`findByNodeKeyLocked`）。
4. **PostgreSQL 时间戳精度暗坑（极易踩坑）**：当前 `UpdateDraft`、`DeleteDraftAt`、`PublishManagedDraft`、`RotateAdminPassword`、`SaveCFTunnel` 使用 `prev.UpdatedAt.Add(time.Nanosecond)` + `time.Time.Equal()` 做乐观锁 CAS；**但 PostgreSQL 的 `TIMESTAMPTZ` 只有微秒（1µs）精度**，直接迁移会导致 `+1ns` 被截断相等，乐观锁彻底失效！

---

## 2. 多租户总体架构设计

```mermaid
flowchart TB
    subgraph Ingress["入口层（混合租户路由）"]
        H1["优先：子域名 Host 路由（acme.center.example.com）"]
        H2["兼容：单域名协议内路由（OwnerNetworkID + 租户前缀 NodeToken）"]
        H3["Admin 入口：/admin/api/system/*（Super-Admin）与 /admin/api/tenants/:id/*"]
    end

    subgraph Runtime["控制面与中继运行时（按租户硬隔离）"]
        TR["TenantManager -> TenantRuntime[tenantID]（独立订阅表/修订号/续签/配额）"]
        PR["PresenceStore（热态在线/端点/RTT/NAT 内存分片表，可选 PG NOTIFY / Redis）"]
        RL["RelayHub（会话键 (tenantID, nodeKey)，强校验同租户转发）"]
        STUN["全局无状态 STUN 监听（跨租户安全复用）"]
    end

    subgraph Storage["可插拔持久层（internal/server/store）"]
        IF["PlatformStore + TenantStore 接口（全方法带 context.Context）"]
        SQ["SQLite 后端（modernc.org/sqlite，WAL + 读写分离，默认零运维）"]
        PG["PostgreSQL 后端（pgx/v5 连接池 + 行级锁 FOR UPDATE + LISTEN/NOTIFY）"]
    end

    H1 --> TR
    H2 --> TR
    H2 --> RL
    H3 --> TR
    TR <--> PR
    TR <--> IF
    RL --> TR
    IF --> SQ
    IF --> PG
```

---

## 3. 租户寻址与现有客户端兼容性设计

对 `acktierd`、`apps/acktier`（Flutter）、`apps/openwrt` 审计发现：**URL 路径前缀路由（如 `https://center.example.com/t/acme`）会在 5 处直接破坏现有客户端**：
1. `engine.go:494` 的 TOFU 会用 `NormalizeServerOrigin` 剥掉路径再请求 `/api/v1/node/owner-trust`；
2. `relay_client.go:248-253` 硬编码 `GET /relay HTTP/1.1` 且 `ownerRelayForControl` 丢弃 `u.Path`；
3. `state/state.go:22-44` 的 `NodeTokens` 仅以 `scheme://host:port` 为键，同域名多路径会互相覆盖 token；
4. `pkg/client/controller_client.go:151-158` 显式拒绝 `u.Path != ""`；
5. Flutter `apps/acktier/lib/src/services/center.dart:24-42` 的 `centerOrigin()` 显式拒绝非 `/admin` 路径。

因此采用 **「双模式混合路由」**，兼顾 SaaS 零改造体验与单 IP / CF Tunnel 场景：

### 模式 A（推荐默认）：子域名 `Host` 路由（100% 零客户端改动）
- 每个租户拥有唯一 `slug`（如 `acme`），入口域名为 `https://acme.center.example.com`（泛域名 DNS + 泛域名证书）。
- 现有 `acktierd`、Flutter、OpenWrt、`/relay`、`trusted-node`、无码 TOFU 注册 **无需任何修改即可 100% 开箱工作**。
- 平台管理台运行在独立管理域（如 `admin.center.example.com`）或独立 `-admin-listen` 端口。

### 模式 B（单域名 / 纯 IP / Cloudflare Tunnel 兼容）：协议内自然路由
当部署在单一域名/IP 上时，按以下规则无侵入分发：
1. **带 `.trust1.` 邀请码注册 & 常规心跳 & MapStream**：现有客户端已自动在请求体/Query 中携带 `OwnerNetworkID`（业主 Ed25519 公钥 SHA-256 指纹），服务端通过 `network_id -> tenant_id` 内存索引直达目标租户（零客户端改动）。
2. **`/relay` 升级与绑定**：将服务端签发的 `NodeToken` 升级为带租户标签的不透明格式 `ntok_<tenantShortID>_<random>`（客户端始终把 `NodeToken` 当不透明字符串存储透传）。`PacketRelayBind` 收到 `(nodeKey, nodeToken)` 后直接解析所属租户，**零线协议修改即可支持同 `nodeKey` 跨租户隔离**。
3. **`trusted-node/pair`**：通过 `X-AckTier-Pairing-Code` 全局唯一短时配对码反查目标 `tenant_id`。
4. **单域名下的 2 个轻量客户端增强（可选，向下兼容）**：
   - 无码注册挑战 `GET /api/v1/node/enrollment/challenge?ownerNetworkId=<id>`；
   - `trusted-node` 挑战 `GET /api/v1/trusted-node/challenge?networkId=<id>`。
   - 若请求既无子域名又无上述参数，则仅当平台显式配置了 `defaultTenant` 时回落到默认租户，否则返回 `400 tenant_required`。

---

## 4. 安全隔离红线（硬性约束）

1. **中继转发强隔离**：
   - `relay.Server.sessions` 改为 `map[RelaySessionKey]*clientSession`，其中 `RelaySessionKey{TenantID string, NodeKey types.PublicKey}`。
   - `PacketRelayForward` 仅在 `sender.TenantID` 命名空间内查找 `dst`；跨租户包直接静默丢弃并计入安全指标，杜绝跨租户队列洪泛（4 MiB `sendCh` DoS）与在线探测。
   - 增加每租户最大中继并发连接数、缓冲字节配额与吞吐限流（复用令牌桶），防止单一噪声租户拖垮整台服务器。
2. **跨租户同公钥防抢注（Composite Key Isolation）**：
   - 严禁把 `node_key` / `machine_key` / `name` 做成全服唯一索引（否则租户 A 提前注册租户 B 的公钥即可对 B 发起抢注 DoS）。
   - 所有表与运行时 Map 全部使用 `(tenant_id, node_key)`、`(tenant_id, machine_key)`、`(tenant_id, lower(name))` 复合键。
3. **业主签名私钥托管安全（Multi-Tenant Managed Signer）**：
   - 单租户时代的本地 `managed-signer.json` 无法扩展到数百租户及多实例 HA。
   - 改为 **信封加密入库**：服务端通过 `-master-key-file` 或环境变量 `ACKTIER_MASTER_KEY`（32B 主密钥，支持 KMS 扩展）派生每租户子密钥（HKDF-SHA256 + `tenant_id` AAD），用 AES-256-GCM 加密租户 Ed25519 私钥存入 `owner_state.encrypted_signer_key`。
   - 签发新版 `SignedPolicy` 时，必须在租户级数据库事务锁内递增 `policy_version`，防止多实例并发签发同一版本号（双花/脑裂）。
4. **两级 RBAC 权限硬边界**：
   - **Super-Admin**：管理租户生命周期（创建/冻结/配额/删除）、平台用户分配、全局 `cftunnel`、全局 STUN/Relay 指标与全局审计；默认不直接篡改 `trusted-node` 租户策略。
   - **Tenant-Admin**：会话严格绑定 `(user_id, allowed_tenant_ids)`；所有 `/admin/api/tenants/:tid/*` 接口在中间件与存储层双重校验归属；无法读取其他租户节点/审计/密钥，也无法访问宿主级 `cftunnel` 或全局配置。
   - `audit` 日志按 `tenant_id` 独立保留与裁剪，禁止租户 A 刷审计把租户 B 的审计记录顶掉。

---

## 5. 存储层抽离与 PostgreSQL 接入方案

### 5.1 核心思路：冷热分离（先降 95% 数据库写压力）

在引入 PostgreSQL 之前，必须先把节点状态拆成两半：

| 类别 | 包含字段 | 存储位置 | 持久化策略 |
| --- | --- | --- | --- |
| **热态运行数据（Ephemeral Presence）** | `Online`、`LastSeen`、`Endpoints`、`Links`（RTT/丢包）、`NAT`、`ControlMapPath`、`ControlViaRelay`、`TransportPorts`、`CanRelay`、`MeshSourceRoute`、`PreferredRelayID` | `PresenceStore`（按 `tenant_id` 分片的内存 Map；多实例 HA 时可选 Redis 或 PG `LISTEN/NOTIFY` 广播增量） | **不写关系型数据库**；可选后台低频（如每 5 分钟）批量异步刷一次 `last_seen_approx` 供控制台离线排序展示 |
| **冷态强一致数据（Durable State）** | 租户元数据、节点身份（`id/machine_key/node_key/name/token_hash/ipv4/ipv6/key_revoked/approved_routes/advertised_routes`）、`pre_auth_keys`、`retired_keys`、`owner_state`、`publications`、`drafts`、`inventory`、`audit`、用户/RBAC、`cftunnel` | `PlatformStore` + `TenantStore`（SQLite 或 PostgreSQL） | 强 ACID 事务写入；`AdvertisedRoutes` 仅在真实变化时落库；**绝不在 `subMu` 锁内做 DB I/O** |

**收益**：
- **对 SQLite**：消除 95%+ 的写事务与 30s `fsync` 风暴，配合 `WAL` 模式，单机 SQLite 即可轻松扛住数十租户、数千并发节点。
- **对 PostgreSQL**：消除每 30 秒全表 `UPDATE JSONB` 引发的 MVCC 死元组膨胀、TOAST 重写与 `autovacuum` 风暴，连接池压力下降一个数量级。

### 5.2 存储接口分层设计（`internal/server/store`）

将当前 73 个紧耦合在 `*FileStore` 上的方法重构为带 `context.Context` 的清晰领域接口（所有单租户旧调用可通过 `DefaultTenantStore` 适配层平滑过渡）：

```go
type PlatformStore interface {
    // 租户生命周期与寻址索引
    CreateTenant(ctx context.Context, req CreateTenantInput) (Tenant, error)
    GetTenant(ctx context.Context, tenantID string) (Tenant, error)
    ResolveTenantBySlug(ctx context.Context, slug string) (Tenant, error)
    ResolveTenantByNetworkID(ctx context.Context, networkID string) (Tenant, error)
    ResolveTenantByPairingHash(ctx context.Context, hash string, now time.Time) (Tenant, error)
    ListTenants(ctx context.Context, filter TenantFilter) ([]Tenant, error)
    UpdateTenantQuota(ctx context.Context, tenantID string, q TenantQuota, expectedRev int64) error
    SuspendOrDeleteTenant(ctx context.Context, tenantID string, hardDelete bool) error

    // 平台级用户/RBAC/基础设施配置
    Users() UserRepository
    CFTunnel(ctx context.Context) (CFTunnelConfig, error)
    SaveCFTunnel(ctx context.Context, cfg CFTunnelConfig, expectedRev int64) error

    // 获取租户作用域仓储
    Tenant(tenantID string) TenantStore
    Close() error
}

type TenantStore interface {
    Nodes() NodeRepository           // 注册/无码注册/O(1)认证/Rekey/改名/路由/吊销/列表
    PreAuthKeys() PreAuthKeyRepo     // 创建/邀请/原子消费/吊销/列表
    Owner() OwnerRepository          // 信任/拓扑/发布(外部&托管)/续签/Trusted-Node配对/历史
    Drafts() DraftRepository         // 摘要/列表/详情/基于 BIGINT revision 的 CAS 更新删除
    Admin() TenantAdminRepository    // 租户审计/库存/Controller 委托/加密托管私钥
}
```

### 5.3 统一多租户关系表结构（SQLite & PostgreSQL 共用模型）

关键改进：
1. **所有表增加 `tenant_id TEXT NOT NULL DEFAULT 'default'` 作为复合主键前导列**；
2. **将高频查询与唯一约束字段从 JSON Blob 提升为独立索引列**（消灭 `AuthenticateNode` O(N) 扫描）；
3. **用显式单调递增 `revision BIGINT` 替代 `+1ns` 时间戳乐观锁**（彻底根治 PostgreSQL 1µs 精度截断 Bug）；
4. **签名原始字节用独立 `BYTEA`/`BLOB` 列存储**（`auth_payload`、`auth_signature`），绝不放进 `JSONB` 导致规范字节被重排破坏 Ed25519 验签！

| 表名 | 主键 / 核心唯一索引 | 关键列与用途 |
| --- | --- | --- |
| `tenants` | `PK (id)`，`UNIQUE (slug)`，`UNIQUE (network_id) WHERE network_id <> ''` | `id, slug, name, network_id, status, max_nodes, max_relay_mbps, next_node_id BIGINT, revision BIGINT, created_at`；**兼作 PostgreSQL 租户级事务行锁锚点** |
| `users` / `user_tenants` | `PK (id)`，`UNIQUE (lower(username))` / `PK (user_id, tenant_id)` | `password_hash, role ('super_admin'\|'tenant_admin'), password_gen BIGINT, disabled` |
| `nodes` | `PK (tenant_id, id)`，`UNIQUE (tenant_id, machine_key)`，`UNIQUE (tenant_id, node_key)`，`UNIQUE (tenant_id, name_lower)` | 独立列：`token_hash, ipv4, ipv6, key_revoked, invite_id, invite_pending, keyless, hostname, os, approved_routes_json, advertised_routes_json, tags_json, created_at`（`token_hash` + `node_key` 走主键/索引 O(1) 认证） |
| `pre_auth_keys` | `PK (tenant_id, id)`，`UNIQUE (tenant_id, key_hash)` | 支持单条 SQL 原子消费：`UPDATE ... SET used_count = used_count + 1 WHERE tenant_id=$1 AND key_hash=$2 AND NOT revoked AND expires_at > $3 AND (reusable OR used_count = 0) RETURNING ...` |
| `retired_keys` | `PK (tenant_id, node_key)` | 租户内已吊销/轮换的历史 `node_key` 集合 |
| `owner_state` | `PK (tenant_id)` | `mode, trust_json, policy_version TEXT/BIGINT, auto_ipv6, policy_source_json, auth_payload BYTEA, auth_signature BYTEA, member_grant_end_json, encrypted_signer_key BYTEA, pairing_hash, pairing_expires_at, revision BIGINT` |
| `publications` | `PK (tenant_id, version_key)` | 按租户保留最近 N 份已验签发布记录（`payload BYTEA`, `signature BYTEA`） |
| `drafts` | `PK (tenant_id, id)` | 独立 `revision BIGINT` 用于安全 CAS 更新/删除/发布 |
| `inventory` | `PK (tenant_id, node_key)` | 运维资产标签元数据 |
| `audit` | `PK (seq)` + `INDEX (tenant_id, seq DESC)` | SQLite `INTEGER PRIMARY KEY` / PG `BIGINT GENERATED ALWAYS AS IDENTITY`；裁剪语句**严格按 `tenant_id` 分区裁剪** |
| `platform_settings` / `tenant_settings` | `PK (name)` / `PK (tenant_id, name)` | 平台级（`cfTunnel`、`defaultTenant`）与租户级（`delegation`、`unsignedPolicy`）配置，均带 `revision BIGINT` |

### 5.4 SQLite 与 PostgreSQL 双驱动工程实现

不引入重型 ORM，采用 **轻量 `sqlcore` + 极薄方言层（`Dialect`）**，90% SQL 复用，DDL 迁移脚本按方言独立维护：

| 维度 | SQLite 后端（默认零运维） | PostgreSQL 后端（高并发/多实例） |
| --- | --- | --- |
| **Go 驱动** | 沿用现有纯 Go `modernc.org/sqlite`（零 CGO） | 引入 `github.com/jackc/pgx/v5`（`pgxpool` + `pgx/v5/stdlib`，支持原生 `LISTEN/NOTIFY`） |
| **连接与并发模式** | 升级为 `journal_mode=WAL`、`synchronous=NORMAL`、`busy_timeout=5000`、`foreign_keys=ON`；拆成 **1 条写连接池 + N 条只读连接池**，读写互不阻塞 | `pgxpool`（默认 `MaxConns=25`, `MinConns=2`, `MaxConnLifetime=30m`），支持连接池参数配置 |
| **租户级 ACID 锁** | 写事务使用 `BEGIN IMMEDIATE`（单文件串行写，避免升级死锁） | `READ COMMITTED` 事务内执行 `SELECT next_node_id FROM tenants WHERE id = $1 FOR UPDATE`（或 `pg_advisory_xact_lock`）——**同租户严格串行分配 IP/版本号，不同租户 100% 并行！** |
| **占位符与方言差异** | `?`、`INSERT OR IGNORE`、`BLOB`、`INTEGER PRIMARY KEY` | `Dialect.Rebind` 自动转换 `$1, $2...`、`ON CONFLICT DO NOTHING`、`BYTEA`/`JSONB`、`BIGINT GENERATED ALWAYS AS IDENTITY` |
| **热读缓存与多实例同步** | 进程内按租户缓存已验签 `ownerPublication`、节点认证条目与用户 `password_gen` | 同上 + 事务提交时执行 `NOTIFY acktier_tenant_evt, '<tenant_id>:<kind>:<rev>'`，各 `acktier-server` 实例通过 `pgx` 监听通道即时失效缓存并触发本实例上的 MapStream 广播 |
| **启动参数与兼容** | 默认 `-data ./data/center/server.sqlite`（不变） | 支持 `-db-driver postgres -db-dsn "postgres://..."` 或环境变量 `ACKTIER_DATABASE_URL`（若 `-data` 以 `postgres://` 开头也可自动识别）；跳过 SQLite 本地文件权限检查；`reset-password` 在 PG 下支持在线执行并通过 `password_gen` 即时踢出旧会话 |
| **Schema 迁移** | `//go:embed migrations/sqlite/*.sql` + `schema_migrations` 表；检测到旧版 `application_id = 0x41434b54` 且无迁移表时，单事务自动把旧 JSON 表无损迁入 `tenant_id='default'` | `//go:embed migrations/postgres/*.sql` + `schema_migrations` 表（迁移启动时加 `pg_advisory_lock` 防多实例同时跑迁移） |

---

## 6. 控制台（`web/admin`）与多端协同调整

### 6.1 `web/admin` 控制台结构拆分
1. **登录与会话升级**：
   - `POST /admin/api/login` 升级为 `{ username, password }`（向后兼容旧单密码引导账号 `admin`）。
   - `GET /admin/api/session` 返回：`user: { id, username, role }`、`tenants: [{ id, slug, name, networkId, ownerMode, setupPending }]`、`capabilities`。
   - `readOnly` 从全局常量改为 **按当前选中租户的 `ownerMode` + 用户角色动态计算**。
2. **平台视角（Super-Admin 专属）**：
   - **租户目录（Tenants）**：查看所有虚拟网络（在线节点数、授权有效期、模式、配额）、一键新建租户（选择托管签名并配置 Overlay 网段，或生成 Trusted-Node 配对码）、冻结/删除租户。
   - **用户与权限（Users）**：创建/禁用租户管理员账号并绑定可管租户列表。
   - **基础设施（System）**：把当前混在 `SecurityView.vue` 的 `CloudflareTunnelPanel.vue`、全局 STUN/Relay 监听健康度、全服中继总流量迁入平台级视图。
3. **租户视角（Super-Admin 切入租户 / Tenant-Admin 默认视图）**：
   - 路由携带租户上下文：`#/t/<tenantId>/overview|nodes|policy|diagnostics|security|audit`，切换租户时取消在途请求并重载数据。
   - `SetupWizard.vue` 从全局阻塞页改造为**单租户引导弹窗/子视图**（托管初始化或 Trusted-Node 配对等待）。
   - 邀请命令生成器（`EnrollmentKeysPanel.vue`）按部署路由模式自动输出子域名 URL 或带 `.trust1.` 信任后缀的注册码。
4. **跨客户端同步说明**：
   - Flutter 客户端内置了 Center 管理台客户端（`apps/acktier/lib/src/services/center.dart:55-186`，直接请求 `/admin/api/*`），改造 `/admin/api/*` 时需同步升级 Flutter 的登录表单与租户选择器（或为单租户兼容保留 `/admin/api/*` 指向 `default` 租户的兼容路由别名）。

---

## 7. 代码目录规划（严格遵守单文件 ≤ 1,000 行）

| 模块 | 规划新增/调整文件 | 职责 |
| --- | --- | --- |
| **热态在线表** | `internal/server/presence/presence.go`<br>`internal/server/presence/presence_test.go` | 分片内存 `PresenceStore`（在线/端点/RTT/NAT），解耦心跳热写与 `subMu` 锁 |
| **存储接口与方言** | `internal/server/store/interfaces.go`<br>`internal/server/store/dialect.go`<br>`internal/server/store/migrations/sqlite/001_init.sql`<br>`internal/server/store/migrations/postgres/001_init.sql` | `PlatformStore`/`TenantStore` 领域接口、SQLite/PG 方言适配、双端版本化迁移脚本与旧库自动升级 |
| **SQLite / PG 实现** | `internal/server/store/sqlstore_platform.go`<br>`internal/server/store/sqlstore_nodes.go`<br>`internal/server/store/sqlstore_owner.go`<br>`internal/server/store/sqlstore_admin.go`<br>`internal/server/store/pg_notify.go`<br>`internal/server/store/storetest/contract.go` | 统一 SQL 核心实现（按领域拆文件 ≤ 1,000 行）、PG `LISTEN/NOTIFY` 失效通道、后端无关的契约测试套件（SQLite 默认跑，设置 `ACKTIER_TEST_PG_DSN` 跑 PG） |
| **租户运行时与路由** | `internal/server/control/tenant_manager.go`<br>`internal/server/control/tenant_runtime.go`<br>`internal/server/control/tenant_routing.go`<br>`internal/server/control/rbac.go`<br>`internal/server/control/signer_vault.go` | 按 `tenant_id` 隔离的订阅/广播/续签运行时、子域名+协议内混合路由、两级 RBAC 中间件、信封加密托管私钥 |
| **中继租户隔离** | `internal/server/relay/relay.go`（局部调整）<br>`internal/server/relay/tenant_quota.go` | `(tenantID, nodeKey)` 复合会话表、同租户转发强校验、按租户连接/带宽配额 |
| **管理台前端** | `web/admin/src/views/TenantsView.vue`<br>`web/admin/src/views/UsersView.vue`<br>`web/admin/src/views/SystemView.vue`<br>`web/admin/src/lib/tenantContext.js` | Super-Admin 平台视图、租户切换器与作用域 API 客户端、中文文案统一放翻译资源 |

---

## 8. 分阶段实施路线与验收标准

建议严格按 **4 个可独立回滚、可独立验收的 Phase** 推进，避免一次性大爆炸重构：

### Phase 1：冷热状态分离 + 存储接口抽离（零行为变化，先根治写瓶颈）
- **内容**：
  1. 新增 `internal/server/presence`，把 `Online`/`LastSeen`/`Endpoints`/`Links`/`NAT`/`ControlMapPath` 等从数据库写路径剥离，修复 `map_stream.go` 在 `subMu` 锁内写库的问题；
  2. 将 `*store.FileStore` 的 73 个方法收敛为 `PlatformStore` / `TenantStore` 接口，替换 `+1ns` 乐观锁为 `BIGINT revision`，消除 `AuthenticateNode` O(N) 扫描；
  3. 升级 SQLite 到 WAL + 读写分离，补齐 `storetest` 契约测试。
- **验收**：现有全仓 `go test -count=1 ./...` 100% 绿灯；1,000 节点模拟心跳压测下 SQLite 写 IOPS 下降 ≥95%。

### Phase 2：PostgreSQL 后端实现 + 旧库迁移 + 多实例同步
- **内容**：
  1. 接入 `github.com/jackc/pgx/v5`，实现 `migrations/postgres/001_init.sql`、租户级 `SELECT ... FOR UPDATE` 事务锁、以及 `LISTEN/NOTIFY` 缓存失效广播；
  2. 支持 `-db-driver postgres -db-dsn` / `ACKTIER_DATABASE_URL`，完成旧 SQLite 自动迁入 `tenant_id='default'`；
  3. 用 `storetest` 在真实 PostgreSQL 容器上跑通并发注册、单次邀请码竞态、版本防回滚与双实例共享库测试。
- **验收**：同一份 `storetest` 在 SQLite 与 PostgreSQL 上 100% 通过；双 `acktier-server` 实例连同一 PostgreSQL 时，实例 A 发布策略可在 1 秒内触发实例 B 的节点收到新 NetMap。

### Phase 3：控制面与中继多租户隔离 + 混合路由 + 信封加密签名
- **内容**：
  1. 拆分 `TenantManager` / `TenantRuntime`；
  2. 实现子域名 `Host` 路由 + 单域名 `OwnerNetworkID` / 租户前缀 `NodeToken` 路由；
  3. 改造 `relay.Server` 为 `(tenantID, nodeKey)` 复合隔离表 + 按租户配额；
  4. 实现 `signer_vault.go`（信封加密多租户托管私钥）与两级 RBAC（`users` / `user_tenants`）。
- **验收**：多租户 E2E 安全测试全绿——证明跨租户中继转发必被拒、跨租户相同 `NodeKey`/`MachineKey`/`Name` 互不冲突不抢注、单域名 `.trust1.` 邀请码与子域名模式对现有 `acktierd` 均零破坏兼容。

### Phase 4：`web/admin` 多租户控制台 + Flutter/CLI 协同
- **内容**：
  1. 上线 Super-Admin（租户管理、用户权限、系统 CF Tunnel/Relay）与 Tenant-Admin 双视角控制台；
  2. 同步适配 `apps/acktier` 内置 Center 管理客户端（`center.dart`）与 `acktierd key/route/acl` 的 `--tenant` 选项；
  3. 重建全部前端产物并更新文档。
- **验收**：端到端浏览器/单测验证 Super-Admin 创建两个租户、分配两个独立租户管理员互不可见、两个租户各自节点通过同一台 `acktier-server` + PostgreSQL 独立成网互不干扰。

---

## 9. 关键决策确认清单（开工前建议拍板）

1. **PostgreSQL 引入策略**：接入 PostgreSQL 需要引入成熟驱动 `github.com/jackc/pgx/v5`（纯 Go，零 CGO，生态标准），默认仍保留零依赖体验的 SQLite 选项——是否确认引入 `pgx/v5`？
2. **默认多租户寻址优先模式**：同时支持“子域名（优先）+ 单域名协议内路由（兜底）”，单域名下是否需要支持 `defaultTenant` 兜底兼容老旧无码 TOFU 客户端？
3. **多实例 HA 范围**：Phase 2 先做到“多 `acktier-server` 共享 PostgreSQL + `LISTEN/NOTIFY` 同步拓扑/缓存”，**不含**跨实例中继互通（即租户内两台走中继的节点需连到同一中继节点，或经外部四层 LB 按租户粘性调度）；跨实例中继联邦是否留作后续独立里程碑？
