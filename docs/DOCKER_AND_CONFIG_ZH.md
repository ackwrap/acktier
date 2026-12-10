# AckTier Docker 容器部署与 JSON/JSONC 配置文件指南

> English version: [Docker Deployment & JSON/JSONC Configuration Guide (English)](DOCKER_AND_CONFIG.md) | 返回主文档：[完整使用与部署指南（中文）](USER_GUIDE_ZH.md) | [中文专题文档目录](README.md)

本文介绍如何使用官方 GHCR 多架构 Docker 镜像与多阶段 `Dockerfile` 部署 `acktier-server`（中心端）和 `acktierd`（客户端 / 子网路由 / 出口节点），并提供服务端与客户端 **JSON / JSONC 配置文件**的完整字段参考。

---

## 1. Docker 镜像与容器化部署

### 1.1 官方 GHCR 镜像与本地多目标构建

发布工作流调用 `.github/workflows/docker.yml`，将 `linux/amd64` 和 `linux/arm64` 镜像推送到 GitHub Container Registry。稳定版 Git 标签 `vX.Y.Z` 对应镜像标签 `:X.Y.Z` 和 `:latest`；发布的提交是 `main` 分支最新提交时，也会更新 `:main`。将 `devel` 快进到 `main` 不会再构建一次镜像。

| 镜像名称 | `Dockerfile` 构建目标 | 包含内容与适用角色 |
| --- | --- | --- |
| `ghcr.io/ackwrap/acktier-server:latest` | `--target server` | 纯净 `acktier-server` 中心服务端（控制流、WebSocket `/relay`、双端口 STUN、Web 管理台 `/admin/` 及内置 ACME） |
| `ghcr.io/ackwrap/acktierd:latest` | `--target client` | `acktierd` 节点守护进程与 CLI，内置 `iproute2`、`iptables`、`nftables`，支持 `/dev/net/tun` + `CAP_NET_ADMIN` 系统网卡、子网路由与出口转发，也支持免特权 `-tun memory` |

如需从仓库根目录 [`Dockerfile`](../Dockerfile) 本地构建镜像：

```sh
# 仅构建纯净服务端镜像
docker build --target server -t acktier-server:local .

# 仅构建客户端 / 路由网关镜像
docker build --target client -t acktierd:local .
```

### 1.2 容器内自动加载配置文件与 CLI 覆盖机制

- **服务端容器（`acktier-server`）**：预设环境变量 `ACKTIER_SERVER_CONFIG=/etc/acktier/server.json`。将配置文件挂载到 `/etc/acktier/server.json` 即可在启动时自动加载；`docker run` 后追加的任何显式命令行参数均会覆盖配置文件中的同名项，且可直接执行离线管理子命令：
  ```sh
  # 先停止正在运行的服务端容器以释放 SQLite 锁，再执行密码重置
  docker run --rm -v acktier-server-data:/var/lib/acktier-server \
    ghcr.io/ackwrap/acktier-server:latest reset-password -data /var/lib/acktier-server/server.sqlite
  ```
- **客户端容器（`acktierd`）**：预设环境变量 `ACKTIER_CONFIG=/etc/acktier/client.json`。仅在守护进程模式启动时自动读取 `/etc/acktier/client.json`，在运行中的容器内执行 CLI 控制命令完全不受影响：
  ```sh
  docker exec acktierd acktierd status
  docker exec acktierd acktierd ping <对端节点名或虚拟IP>
  ```

### 1.3 快速部署：纯服务端容器（`acktier-server`）

推荐配合现成的 Compose 模板使用：
- 独立服务端（对接宿主机 Nginx / Lucky / 1Panel / 宝塔，或开启内置公网 IP ACME）：[`deploy/docker/docker-compose.server.yml`](../deploy/docker/docker-compose.server.yml)
- 服务端 + Caddy 自动域名 HTTPS 一键编排：[`deploy/docker/docker-compose.caddy.yml`](../deploy/docker/docker-compose.caddy.yml)

单容器启动示例（以宿主机本机反代终止域名 TLS + 直连 UDP STUN 为例，模板见 [`deploy/config/server.example.json`](../deploy/config/server.example.json)）：

```sh
docker run -d --name acktier-server --restart unless-stopped \
  -p 127.0.0.1:15662:15662/tcp \
  -p 3478:3478/udp -p 3479:3479/udp \
  -v /opt/acktier/server.json:/etc/acktier/server.json:ro \
  -v acktier-server-data:/var/lib/acktier-server \
  ghcr.io/ackwrap/acktier-server:latest
```

> **提示**：纯服务端容器默认不挂载 `/dev/net/tun`，建议在 `server.json` 中设置 `"centerNode": false`。关于域名反代与内置公网 IP ACME 的分流选型，详见 [反向代理部署指南](REVERSE_PROXY_ZH.md)。

### 1.4 快速部署：客户端 / 子网路由 / 出口节点容器（`acktierd`）

完整 Compose 模板见 [`deploy/docker/docker-compose.client.yml`](../deploy/docker/docker-compose.client.yml)，配置示例见 [`deploy/config/client.example.json`](../deploy/config/client.example.json)：

```sh
# 1. 系统 TUN 模式（支持组网互访、子网路由与出口节点；代理宿主机局域网子网时建议加 --network host）
docker run -d --name acktierd --restart unless-stopped \
  --cap-add NET_ADMIN --device /dev/net/tun:/dev/net/tun \
  --sysctl net.ipv4.ip_forward=1 \
  -v /opt/acktier/client.json:/etc/acktier/client.json:ro \
  -v acktier-client-data:/var/lib/acktier \
  ghcr.io/ackwrap/acktierd:latest

# 2. 免特权内存网卡模式（无需 /dev/net/tun 与 CAP_NET_ADMIN，适合受限容器环境）
docker run -d --name acktierd-mem --restart unless-stopped \
  -v acktier-client-data:/var/lib/acktier \
  ghcr.io/ackwrap/acktierd:latest -tun memory -upnp=false -lan-discovery=false -server https://vpn.example.com
```

---

## 2. JSON / JSONC 配置文件通用规则

`acktier-server` 与 `acktierd` 原生支持通过单个配置文件管理全部运行参数：

- **指定方式**：
  - 服务端：`acktier-server -config /path/to/server.json`，未传 `-config` 时回退检查环境变量 `ACKTIER_SERVER_CONFIG`（文件存在时自动加载）。
  - 客户端：`acktierd -config /path/to/client.json`（或 `acktierd daemon -config ...`），未传 `-config` 时回退检查环境变量 `ACKTIER_CONFIG`（文件存在时自动加载）。
- **支持 JSONC 注释**：除标准 JSON 外，原生支持 `//` 单行注释与 `/* ... */` 多行块注释，可直接复制仓库 [`deploy/config/*.example.json`](../deploy/config/) 模板按需修改。
- **严格字段校验**：遇到任何未知字段名会**立即报错退出**，避免拼写错误被静默忽略。
- **优先级顺序（从高到低）**：**命令行显式传入的 `-flag` 参数** > **`-config` / 环境变量指定的 JSONC 文件** > **程序内置默认值**。

---

## 3. 服务端配置文件参考（`server.json`）

配置模板：
- 反向代理 / 标准部署模板：[`deploy/config/server.example.json`](../deploy/config/server.example.json)
- 纯公网 IP 内置 ACME 模板：[`deploy/config/server-acme-ip.example.json`](../deploy/config/server-acme-ip.example.json)

```jsonc
{
  // 单端口反代合一模式示例（域名 TLS 由 Caddy / Nginx / Lucky / 1Panel 托管）
  "listen": "0.0.0.0:15662",
  "adminListen": "same",
  "trustedProxies": ["loopback", "private"],
  "publicUrl": "https://vpn.example.com",
  "stun": "0.0.0.0:3478",
  "stunAlt": "0.0.0.0:3479",
  "stunPublicHost": "203.0.113.10", // 域名套 CDN 或跨机反代时填 VPS 真实公网 IP
  "data": "/var/lib/acktier-server/server.sqlite",
  "credentialsFile": "/var/lib/acktier-server/server-credentials.json",
  "managedOwner": true,
  "centerNode": false
}
```

### 3.1 监听、反向代理与 STUN 字段

| JSON 字段 | 类型 | 对应 CLI 参数 | 说明 |
| --- | --- | --- | --- |
| `listen` | `string` | `-listen` | 节点控制面与 `/relay` 监听地址（如 `"127.0.0.1:15662"`、`":15662"`） |
| `adminListen` | `string` | `-admin-listen` | `/admin/` 管理台监听地址；填 `"same"` 与 `listen` 共用端口，填 `""` 禁用独立监听 |
| `trustedProxies` | `string \| string[]` | `-trusted-proxies` | 信任反代转发头（`X-Forwarded-For`/`Proto`）的来源：`"loopback"`、`"private"` 或 CIDR 列表 |
| `publicUrl` | `string` | `-public-url` | 向节点下发的完整外部访问 URL（如 `"https://vpn.example.com"`），反代场景必配 |
| `publicHost` | `string` | `-public-host` | 无反代直连时对外宣告的域名或公网 IP |
| `stun` / `stunAlt` | `string` | `-stun` / `-stun-alt` | 主 / 备 UDP STUN 监听地址（默认 `"0.0.0.0:3478"` / `"0.0.0.0:3479"`，传 `""` 禁用） |
| `stunPublicHost` | `string` | `-stun-public-host` | 主 STUN 对外通告的直连公网 IP/主机名（反代域名经过 CDN/WAF 时指定源站 IP） |
| `stunAltPublicHost` | `string` | `-stun-alt-public-host` | 备 STUN 对外通告的公网 IP/主机名（留空默认复用 `stunPublicHost`） |

### 3.2 存储、数据库与所有权签名字段

| JSON 字段 | 类型 | 对应 CLI 参数 | 说明 |
| --- | --- | --- | --- |
| `data` | `string` | `-data` | SQLite 数据库文件路径（默认 `"./data/center/server.sqlite"`） |
| `dbDriver` | `string` | `-db-driver` | 数据库驱动：`"auto"`（默认）、`"sqlite"` 或 `"postgres"` |
| `dbDsn` | `string` | `-db-dsn` | 数据库连接串（使用 PostgreSQL 时填写 `postgres://...`） |
| `masterKeyFile` | `string` | `-master-key-file` | 主加密密钥文件路径（保护库内托管签名密钥与敏感字段） |
| `credentialsFile` | `string` | `-credentials-file` | 首次启动写入初始管理员密码的文件路径 |
| `adminPasswordFile` | `string` | `-admin-password-file` | 从指定文件读取初始/重置管理员密码（便于容器 Secret 挂载） |
| `resetAdminPassword` | `bool` | `-reset-admin-password` | 启动时结合密码文件或生成新密码执行管理员密码重置 |
| `managedOwner` | `bool` | `-managed-owner` | 非交互式自动初始化默认「中心托管签名」模式 |
| `managedSigner` | `string` | `-managed-signer` | 托管签名私钥文件路径（可选外部持久化路径） |
| `centerNode` | `bool` | `-center-node` | 是否在中心进程内启用虚拟节点；**纯服务端容器无 TUN 时建议设为 `false`** |
| `allowKeylessJoin` | `bool` | `-allow-keyless-join` | 是否允许节点不带预授权入网码直接提交待审批入网申请 |
| `disableRelayData` | `bool` | `-disable-relay-data` | 仅保留信令、策略分发与 STUN，禁用中心数据面流量中继 |
| `multiTenant` | `bool` | `-multi-tenant` | 启用多租户模式 |
| `baseDomain` | `string` | `-base-domain` | 多租户或子域路由使用的基础域名 |
| `delegateController` | `string` | `-delegate-controller` | 委派控制器配置项 |

### 3.3 内置 TLS、纯公网 IP ACME 与 Cloudflare Tunnel 字段

| JSON 字段 | 类型 | 对应 CLI 参数 | 说明 |
| --- | --- | --- | --- |
| `tlsCert` / `tlsKey` | `string` | `-tls-cert` / `-tls-key` | 外部 TLS 证书链与私钥 PEM 路径（支持每 15 秒及 `SIGHUP` 零断流热重载） |
| `acmeHosts` | `string \| string[]` | `-acme-hosts` | 启用内置 ACME 自动签发的域名或公网 IPv4/IPv6；**纯公网 IP 自动启用 Let's Encrypt `shortlived` 证书配置** |
| `acmeEmail` | `string` | `-acme-email` | ACME 账户联系邮箱（可选） |
| `acmeHttp` | `string` | `-acme-http` | ACME `http-01` 挑战监听地址（如 `"0.0.0.0:80"`） |
| `acmeTlsAlpn` | `string` | `-acme-tls-alpn` | ACME `tls-alpn-01` 挑战监听地址（如 `"0.0.0.0:443"`） |
| `acmeProfile` | `string` | `-acme-profile` | 显式指定 ACME Profile（留空时对纯 IP 自动选择 `"shortlived"`） |
| `acmeStaging` | `bool` | `-acme-staging` | 使用 Let's Encrypt 测试环境（调试签发流程时防止触发速率限制） |
| `acmeDirectory` | `string` | `-acme-directory` | 自定义 ACME CA 目录 URL |
| `acmeCacheDir` | `string` | `-acme-cache-dir` | ACME 证书与账户密钥缓存目录 |
| `cfTunnelToken` | `string` | `-cf-tunnel-token` | Cloudflare 命名隧道 Token（内置拉起 `cloudflared` 接入公网） |
| `cfQuickTunnel` | `bool` | `-cf-quick-tunnel` | 启用免账号 Cloudflare `trycloudflare.com` 临时测试隧道 |
| `cfCloudflaredBin` | `string` | `-cf-cloudflared-bin` | 指定本地 `cloudflared` 可执行文件路径 |
| `cfAutoDownload` | `bool` | `-cf-auto-download` | 未找到 `cloudflared` 时是否允许自动下载官方二进制 |

---

## 4. 客户端配置文件参考（`client.json`）

配置模板：[`deploy/config/client.example.json`](../deploy/config/client.example.json)

```jsonc
{
  "server": "https://vpn.example.com",
  "hostname": "office-gw",
  "state": "/var/lib/acktier/state.json",
  "tun": "os",
  "udp": ":15664",
  "hy2": ":15665",
  "relayMode": "auto",
  "advertiseRoutes": ["192.168.10.0/24"],
  "advertiseExitNode": false,
  "exitForwarding": "auto"
}
```

### 4.1 入网身份、虚拟网卡与本机控制字段

| JSON 字段 | 类型 | 对应 CLI 参数 | 说明 |
| --- | --- | --- | --- |
| `server` | `string` | `-server` | 中心服务器 URL（如 `"https://vpn.example.com"`） |
| `authKey` | `string` | `-auth-key` | 首次自动入网使用的预授权入网码（完成入网持久化到 `state` 后可移除） |
| `hostname` | `string` | `-hostname` | 覆盖上报给中心的节点设备名称 |
| `state` | `string` | `-state` | 节点私钥、信任锚点与会话状态持久化文件路径 |
| `requireJoined` | `bool` | `-require-joined` | 要求 `state` 已完成入网授权，未入网则拒绝启动 |
| `tlsCa` | `string` | `-tls-ca` | 中心使用私有自签 CA 时的根证书 PEM 文件路径（公网正规 CA 无需配置） |
| `controlLeaseTtl` | `string` | `-control-lease-ttl` | 控制流断线期间保留当前签名授权的最长租约（默认 `"4h"`） |
| `trustedDir` | `string` | `-trusted-dir` | 可信节点模式（Trusted Node）本地策略与签名密钥存储目录 |
| `tun` | `string` | `-tun` | 虚拟网卡模式：`"auto"`（默认）、`"os"`（系统真实 TUN）或 `"memory"`（免特权内存网卡） |
| `ifname` | `string` | `-ifname` | 自定义系统虚拟网卡名称（Linux/Windows 默认自动分配 `acktier*`） |
| `mtu` | `int` | `-mtu` | 虚拟网卡 MTU（默认 `1280`） |
| `ipc` | `string` | `-ipc` | 本机 IPC 套接字/命名管道路径 |
| `api` | `string` | `-api` | 本机控制 LocalAPI HTTP 监听地址（默认 `"127.0.0.1:41920"`） |

### 4.2 多协议直连、NAT 穿透、中继与路由出口字段

| JSON 字段 | 类型 | 对应 CLI 参数 | 说明 |
| --- | --- | --- | --- |
| `udp` / `tcp` | `string` | `-udp` / `-tcp` | 原生直连 UDP / TCP 监听地址（传 `""` 可禁用对应协议） |
| `hy2` / `anytls` | `string` | `-hy2` / `-anytls` | Hysteria 2（QUIC/UDP）与 AnyTLS（TLS/TCP）监听地址（传 `""` 可禁用） |
| `upnp` | `bool` | `-upnp` | 自动通过路由器 UPnP / NAT-PMP / PCP 申请端口映射（默认 `true`） |
| `lanDiscovery` | `bool` | `-lan-discovery` | 同局域网 L2 广播/组播免打洞直连发现（默认 `true`） |
| `publicStun` | `bool` | `-public-stun` | 允许使用公共 STUN 服务器辅助 NAT 探测 |
| `stunServers` | `string \| string[]` | `-stun-servers` | 自定义附加 STUN 服务器地址列表 |
| `savedListeners` | `bool` | `-saved-listeners` | 复用 `state` 中持久化的随机监听端口号以提升重启后端口一致性 |
| `liveListeners` | `bool` | `-live-listeners` | 始终启动活跃传输监听器 |
| `relayMode` | `string` | `-relay-mode` | Peer Mesh 对等跳板中继模式：`"auto"`（默认，公网可达时自动协助）、`"on"` 或 `"off"` |
| `relayMaxMbps` | `int` | `-relay-max-mbps` | 作为 Peer Mesh 跳板转发他节点流量的最大带宽上限（Mbps，`0` 为不限速） |
| `canRelay` | `bool` | `-can-relay` | 是否向控制中心宣告本节点具备对等中继转发能力 |
| `advertiseRoutes` | `string \| string[]` | `-advertise-routes` | 向上报请批准的局域网子网 CIDR（如 `["192.168.10.0/24", "10.10.0.0/16"]`） |
| `advertiseExitNode` | `bool` | `-advertise-exit-node` | 宣告本节点作为全流量出口节点（需在策略中批准 `0.0.0.0/0` / `::/0`） |
| `exitNode` | `string` | `-exit-node` | 客户端启动时指定使用的出口节点名称或 ID（传 `"none"` 或 `""` 不启用） |
| `allowLanAccess` | `bool` | `-allow-lan-access` | 开启出口节点时是否保留访问本机直连局域网网段（默认 `true`） |
| `exitForwarding` | `string` | `-exit-forwarding` | 出口与子网转发引擎：`"auto"`（默认，Linux 优先内核 `nftables`）、`"userspace"` 或 `"kernel"` |
| `exitUpstream` | `string` | `-exit-upstream` | 出口节点上游代理地址（支持将组网出口流量链式转交上游 SOCKS5/HTTP 代理） |
| `sub2proxy` | `string` | `-sub2proxy` | 订阅链接转上游出口代理配置源 |
| `exitUpstreamMode` | `string` | `-exit-upstream-mode` | 上游代理分流/转发模式 |
| `exitUpstreamDns` | `string` | `-exit-upstream-dns` | 出口上游 DNS 解析器地址 |

---

## 5. `deploy/` 官方部署模板索引

| 模板路径 | 用途说明 |
| --- | --- |
| [`deploy/config/server.example.json`](../deploy/config/server.example.json) | 服务端 JSONC 配置模板（域名反向代理 + 直连 UDP STUN 推荐布局） |
| [`deploy/config/server-acme-ip.example.json`](../deploy/config/server-acme-ip.example.json) | 服务端纯公网 IP（无域名）内置 Let's Encrypt `shortlived` ACME 配置模板 |
| [`deploy/config/client.example.json`](../deploy/config/client.example.json) | 客户端 / 子网路由 / 出口节点 JSONC 配置模板 |
| [`deploy/docker/docker-compose.server.yml`](../deploy/docker/docker-compose.server.yml) | 纯净 `acktier-server` Docker Compose 部署编排 |
| [`deploy/docker/docker-compose.caddy.yml`](../deploy/docker/docker-compose.caddy.yml) | `acktier-server` + Caddy 自动域名 HTTPS 一体化 Compose 编排 |
| [`deploy/docker/docker-compose.client.yml`](../deploy/docker/docker-compose.client.yml) | `acktierd` 容器客户端 / 子网路由网关 Compose 编排 |
| [`deploy/reverse-proxy/README.md`](../deploy/reverse-proxy/README.md) | 反向代理配置模板目录说明与面板配置核对清单 |
| [`deploy/reverse-proxy/Caddyfile`](../deploy/reverse-proxy/Caddyfile) | Caddy 反向代理即用配置模板 |
| [`deploy/reverse-proxy/nginx.conf`](../deploy/reverse-proxy/nginx.conf) | 原生 Nginx / OpenResty 反向代理（含 WebSocket `/relay`）配置模板 |
| [`deploy/reverse-proxy/traefik-dynamic.yml`](../deploy/reverse-proxy/traefik-dynamic.yml) | Traefik 动态路由与 TLS 反向代理配置模板 |
| [`deploy/reverse-proxy/apache-vhost.conf`](../deploy/reverse-proxy/apache-vhost.conf) | Apache `httpd`（`mod_proxy_wstunnel`）反向代理虚拟主机模板 |
