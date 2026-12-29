# AckTier 完整使用与部署指南（中文）

> English version: [User & Deployment Guide (English)](USER_GUIDE.md) | 专题导航：[中文文档目录](README.md) | [Docker 与 JSON 配置指南](DOCKER_AND_CONFIG_ZH.md) | [反向代理部署指南](REVERSE_PROXY_ZH.md)

**AckTier** 是跨平台 Mesh 虚拟组网系统。中心负责信令、STUN 和中继；默认由中心签发策略，也可指定一台在线可信节点签发。可信节点模式下，中心控制台只读，每台设备都会独立验签。

---

## 1. 核心组件与角色

AckTier 一共只需要两个独立可执行程序（单文件无运行时依赖）：

| 可执行文件 | 角色 | 部署位置 | 核心职责 |
| --- | --- | --- | --- |
| `acktier-server` | 中心服务器 | 公网/内网 VPS | 节点控制流（HTTPS）、中心中继、双端口 STUN、Web 管理台 `/admin/` |
| `acktierd` | 节点守护进程和 CLI | 接入设备 | 启动组网节点，执行诊断、本机控制和可信节点管理。 |

### 获取二进制程序与 Docker 镜像

- **方式 A（推荐）：下载预编译发布包**
  - 前往 [GitHub Releases](https://github.com/ackwrap/acktier/releases) 下载对应平台包：
    - 中心包：`acktier-center-<版本>-<系统>-<架构>`（含 `acktier-server`、`acktierd`）
    - 客户端包：`acktier-client-<版本>-<系统>-<架构>`（含 `acktierd`；Windows 包已附带匹配架构的 `wintun.dll`）
  - 下载同版本 `SHA256SUMS.txt` 校验完整性后再解压。
- **方式 B：官方 GHCR 多架构 Docker 镜像**（`linux/amd64`、`linux/arm64`）：
  - 纯净服务端：`ghcr.io/ackwrap/acktier-server:latest`（或本地构建 `docker build --target server -t acktier-server:local .`）
  - 客户端 / 路由网关：`ghcr.io/ackwrap/acktierd:latest`（内置 `iproute2`/`iptables`/`nftables`，或本地构建 `docker build --target client -t acktierd:local .`）
  - 完整编排与配置字段见 [Docker 容器部署与 JSON/JSONC 配置指南](DOCKER_AND_CONFIG_ZH.md)。
- **方式 C：源码编译**（需要 Go 1.27.4+）：
  ```sh
  go build -trimpath -ldflags='-s -w' -o bin/ ./cmd/...
  ```

---

## 2. 端口规划与防火墙建议（以 `15662` 为例）

因为操作系统中 **TCP 与 UDP 端口空间相互独立**，STUN（UDP）可以直接复用中心控制面和管理台的端口号，**大幅减少需要放行的防火墙端口数量**。

以下以 **`15662`**（主服务端口）和 **`15663`**（管理台/备 STUN 端口）作为推荐高位示例端口（你可以自由替换为任意未占用的高位端口）：

### 2.1 中心服务器（`acktier-server`）端口方案

| 建议端口 | 协议 | 用途 | 对应参数 | 防火墙建议 |
| --- | --- | --- | --- | --- |
| **`15662`** | **TCP** | 节点控制面 HTTPS + 中心中继 TLS | `-listen :15662` | 对节点来源放行（通常 `0.0.0.0/0` 及 `::/0`） |
| **`15662`** | **UDP** | 主 STUN（公网地址发现与打洞） | `-stun :15662` | 同上（与控制面复用同一端口号） |
| **`15663`** | **TCP** | Web 管理台 `/admin/`（HTTPS） | `-admin-listen 127.0.0.1:15663` 或 `:15663` | **推荐仅绑定 `127.0.0.1:15663` 不开公网**，走 SSH 隧道访问；若需公网直连，建议仅放行管理员 IP |
| **`15663`** | **UDP** | 备 STUN（NAT 类型识别） | `-stun-alt :15663` | 对节点来源放行（与管理台复用同一端口号） |

- **最简放行结果**：只需要开 **`15662`（TCP + UDP）** 和 **`15663`（UDP，若后台也公网直连则再加 TCP）**。
- **双栈说明**：在 Linux 上使用 `:15662`（或 `0.0.0.0:15662`）时 Go 会自动启用 IPv4 + IPv6 双栈监听；如需同时使用 IPv6，请在云防火墙同时放行 `::/0`。

### 2.2 公网节点 / 跳板机（`acktierd`，可选）端口方案

如果某台公网服务器同时运行 `acktierd` 作为直连节点或 Peer Mesh 跳板，也可以用 **2 个复用端口**承载全部 4 种数据面传输协议：

| 建议端口 | 协议 | 用途 | 对应参数 |
| --- | --- | --- | --- |
| **`15664`** | **TCP + UDP** | 标准直连 TCP + 标准直连 UDP（含打洞） | `-tcp :15664 -udp :15664` |
| **`15665`** | **TCP + UDP** | AnyTLS（TLS/TCP）+ Hysteria 2（QUIC/UDP） | `-anytls :15665 -hy2 :15665` |

---

## 3. 中心端 TLS 证书方案选型

非本机回环（`127.0.0.1`）监听必须启用 TLS（管理台远程访问强制要求 HTTPS）。你可以按实际条件任选以下一种方案：

| 方案 | 适用场景 | 是否依赖 `80/443` 端口 | 节点是否需要 `-tls-ca` | 推荐度 |
| --- | --- | --- | --- | --- |
| **方案 1：反向代理托管域名证书**（`-trusted-proxies` + `-public-url`） | 服务器已有域名与 Caddy / Nginx / Lucky / 1Panel / 宝塔 / NPM / Traefik | 由反代复用 `:443` | **不需要**（也无需填端口） | **域名部署首选**（详见 [反向代理指南](REVERSE_PROXY_ZH.md)） |
| **方案 2：域名证书 / 外部 PEM 文件**（`-tls-cert` + `-tls-key`） | 有域名（`acme.sh` / `certbot` / 云厂商免费证书）或企业已有 PKI | 否（证书由外部签好，中心只开 `15662` 等端口） | 正规 CA 不需要；私有 CA 需要 | **独立端口直连首选** |
| **方案 3：私有自签 CA 证书**（`-tls-cert` + `-tls-key`） | 纯 IP 部署、无域名、且不想或无法开放 `80`/`443` | **否**（完全不占 `80`/`443`） | 需要分发 `ca.crt` 给节点 | **纯 IP 免 80/443 稳妥方案** |
| **方案 4：内置 ACME 自动签发**（`-acme-hosts`） | 纯公网 IP（自动使用 Let's Encrypt `shortlived`）或独立无反代域名 | **是**（需公网可达 `80/TCP` 或 `443/TCP`） | **不需要**（系统原生信任） | **纯公网 IP 免自签便捷方案** |

> **说明**：
> - `acktier-server` 对外部 `-tls-cert`/`-tls-key` 文件原生支持**零断流热重载**（每 15 秒自动检测变化，Linux/macOS 支持 `SIGHUP` 立即生效），已有连接不断开。
> - **内置 ACME IP 证书目前属于可选临时便捷功能，并非部署必选项**（Let's Encrypt IP 证书强制 6 天短周期 `shortlived` 且必须校验公网 `80` 或 `443` 端口）。若需启用，详见 [TLS 与内置 ACME 专题文档](TLS_AND_ACME.md)。

---

## 4. 部署中心服务器（`acktier-server`）

下面以 Linux 服务器（示例公网地址 `mesh.example.com` 或 `203.0.113.10`、端口 `15662`/`15663`）为例。

### 4.1 准备目录与证书（以方案 1 / 方案 2 为例）

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin acktier 2>/dev/null || true
sudo install -d -m 0755 /opt/acktier/bin /opt/acktier/tls
sudo install -d -m 0700 -o acktier -g acktier /opt/acktier/data
# 将 acktier-server 和 acktierd 放入 /opt/acktier/bin 并 chmod 755
```

- **如果你已有域名证书**：把 `fullchain.pem` 和 `privkey.pem` 放到 `/opt/acktier/tls/`，私钥权限设为 `0600` 并归属 `acktier` 用户。
- **如果你是纯 IP 且用私有 CA（无需 `80/443` 端口）**：请在**受信任的离线管理机 / Owner 电脑**上生成私有 CA 并签发服务端证书（替换 `203.0.113.10` 为中心公网 IP），**切勿将 `ca.key` 留在中心服务器或交给 `acktier` 服务账号读取**：

```sh
# 在受信任的管理机/离线机执行（保留 ca.key 离线保管，勿上传到中心）
mkdir -p ./acktier-pki && chmod 700 ./acktier-pki

openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
  -keyout ./acktier-pki/ca.key -out ./acktier-pki/ca.crt \
  -subj "/CN=AckTier Private CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"
chmod 600 ./acktier-pki/ca.key

cat > ./acktier-pki/server.ext <<'EOF'
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=IP:203.0.113.10,IP:127.0.0.1,DNS:localhost
EOF

openssl req -newkey rsa:2048 -nodes \
  -keyout ./acktier-pki/server.key -out ./acktier-pki/server.csr \
  -subj "/CN=203.0.113.10"

openssl x509 -req -in ./acktier-pki/server.csr \
  -CA ./acktier-pki/ca.crt -CAkey ./acktier-pki/ca.key -CAcreateserial \
  -out ./acktier-pki/server.crt -days 825 -sha256 \
  -extfile ./acktier-pki/server.ext

rm -f ./acktier-pki/server.csr ./acktier-pki/server.ext
```

仅将服务端证书 `server.crt` 和服务端私钥 `server.key` 上传到中心服务器并设置最小权限（`ca.crt` 仅需分发给节点，`ca.key` 永远留在离线签发机）：

```sh
# 在中心服务器执行（仅安装 server.crt 与 server.key，不存放 ca.key）
sudo install -m 0644 -o acktier -g acktier ./server.crt /opt/acktier/tls/server.crt
sudo install -m 0600 -o acktier -g acktier ./server.key /opt/acktier/tls/server.key
```

### 4.2 配置 `systemd` 服务并启动

创建 `/etc/systemd/system/acktier-server.service`（`-public-host` 填你的域名或公网 IP；管理台默认仅监听 `127.0.0.1:15663`，如需公网直连改为 `:15663`）：

```ini
[Unit]
Description=AckTier Control & Relay Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=acktier
Group=acktier
RuntimeDirectory=acktier
AmbientCapabilities=CAP_NET_ADMIN
WorkingDirectory=/opt/acktier
ExecStart=/opt/acktier/bin/acktier-server \
  -listen :15662 \
  -admin-listen 127.0.0.1:15663 \
  -public-host 203.0.113.10 \
  -stun :15662 \
  -stun-alt :15663 \
  -tls-cert /opt/acktier/tls/server.crt \
  -tls-key /opt/acktier/tls/server.key \
  -data /opt/acktier/data/server.sqlite \
  -credentials-file /opt/acktier/data/server-credentials.json
Restart=on-failure
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

启动并查看状态：

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now acktier-server
sudo systemctl status acktier-server
```

> **如果中心服务器带宽有限**：可在 `ExecStart` 中追加 `-disable-relay-data`。中心仍提供控制面、STUN 和打洞信令，但不再转发数据面流量，节点自动走直连或 Peer Mesh 跳板。

### 4.3 获取初始管理员密码并访问管理后台

首次启动时，中心会自动生成高强度初始密码并写入 `/opt/acktier/data/server-credentials.json`（仅属主可读）：

```sh
sudo cat /opt/acktier/data/server-credentials.json
```

- **推荐访问方式（SSH 端口转发，后台不暴露公网）**：
  在你的本地电脑执行：
  ```sh
  ssh -L 15663:127.0.0.1:15663 <用户>@203.0.113.10
  ```
  然后浏览器打开 `https://127.0.0.1:15663/admin/` 登录。
- **公网直连方式**（当 `-admin-listen :15663` 时）：
  浏览器打开 `https://203.0.113.10:15663/admin/`（或域名 `https://mesh.example.com:15663/admin/`）。
- **忘记密码如何重置**：必须先停止中心进程（SQLite 独占锁），然后用相同 `-data` 路径重置：
  ```sh
  sudo systemctl stop acktier-server
  sudo -u acktier /opt/acktier/bin/acktier-server reset-password -data /opt/acktier/data/server.sqlite
  sudo systemctl start acktier-server
  ```

### 4.4 Windows 运行中心（简明示例）

```powershell
$CenterData = Join-Path $env:LOCALAPPDATA 'AckTier\center\private'
& "C:\Program Files\AckTier\acktier-server.exe" `
  -listen :15662 -admin-listen 127.0.0.1:15663 `
  -public-host 203.0.113.10 -stun :15662 -stun-alt :15663 `
  -tls-cert C:\AckTier\tls\server.crt -tls-key C:\AckTier\tls\server.key `
  -data (Join-Path $CenterData 'server.sqlite') `
  -credentials-file (Join-Path $CenterData 'server-credentials.json')
```

### 4.5 使用 JSON/JSONC 配置文件（`-config`）与 Docker 快速部署

`acktier-server`（`-config` / `ACKTIER_SERVER_CONFIG`）与 `acktierd`（`-config` / `ACKTIER_CONFIG`）均支持带 `//` 与 `/* */` 注释的 JSONC 配置文件，未知字段启动即报错，显式命令行参数自动覆盖配置文件同名项：

- **配置文件启动**：复制 [`deploy/config/server.example.json`](../deploy/config/server.example.json)（反代模式）、[`deploy/config/server-acme-ip.example.json`](../deploy/config/server-acme-ip.example.json)（纯公网 IP ACME）或 [`deploy/config/client.example.json`](../deploy/config/client.example.json)（客户端），运行 `acktier-server -config /etc/acktier/server.json` 或 `acktierd -config /etc/acktier/client.json`。
- **Docker / Compose 一键运行**：容器挂载 `/etc/acktier/server.json` 或 `/etc/acktier/client.json` 自动生效，现成编排位于 [`deploy/docker/docker-compose.server.yml`](../deploy/docker/docker-compose.server.yml)、[`deploy/docker/docker-compose.caddy.yml`](../deploy/docker/docker-compose.caddy.yml) 与 [`deploy/docker/docker-compose.client.yml`](../deploy/docker/docker-compose.client.yml)。详见 **[Docker 容器部署与 JSON/JSONC 配置指南](DOCKER_AND_CONFIG_ZH.md)**。

---

## 5. 选择签名模式

1. 登录 `/admin/`，初始化默认的**中心托管**模式。无界面部署可用 `-managed-owner`。
2. 生成入网申请码，把**节点接入地址和完整入网码**通过可信渠道交给接入设备。更新后的托管中心签发的码已包含验签公钥，新节点等待管理员批准，无需单独下载 `trust.json`。旧码仍需配合信任文件首次入网；若使用私有 CA，也需提供对应 CA。

如果中心只负责协调和广播，选择 [可信节点模式](OWNER_CONTROL.md#trusted-node-mode)。中心生成一次性配对码，等待指定的唯一节点在线签名配对。配对后中心控制台只读，所有设备和策略管理都在可信节点进行；新设备也从该节点取得 `trust.json`。

---

## 6. 部署节点并接入组网（`acktierd`）

### 6.1 启动节点守护进程

以下命令中的 `trust.json` 适用于可信节点模式和旧入网码。使用新版托管入网码时，可跳过安装信任文件的步骤和 `-owner-trust` 参数，在 `acktierd up --auth-key` 中提供完整码。

#### Linux（需 `/dev/net/tun` 和 `CAP_NET_ADMIN`）

```sh
sudo install -d -m 0700 /var/lib/acktier/node
sudo install -m 0600 ./trust.json /var/lib/acktier/node/owner-trust.json
# 若中心使用私有 CA，同时安装 ca.crt：
# sudo install -m 0644 ./ca.crt /var/lib/acktier/node/ca.crt

sudo /opt/acktier/bin/acktierd \
  -tun os \
  -state /var/lib/acktier/node/state.json \
  -owner-trust /var/lib/acktier/node/owner-trust.json \
  -tls-ca /var/lib/acktier/node/ca.crt   # 正规 CA 证书可省略此参数
```

#### Windows（需管理员权限 PowerShell，`wintun.dll` 与 `acktierd.exe` 同目录）

```powershell
$NodeData = Join-Path $env:ProgramData 'AckTier\node\private'
& "C:\Program Files\AckTier\acktierd.exe" `
  -tun os `
  -state (Join-Path $NodeData 'state.json') `
  -owner-trust C:\AckTier\trust.json `
  -tls-ca C:\AckTier\ca.crt   # 正规 CA 证书可省略
```

#### 无特权模式 / 容器冒烟测试

若无系统 TUN 权限，可使用 `acktierd -tun memory -upnp=false -lan-discovery=false` 运行内存网卡模式（用 `acktierd ping` 测试连通性）。

### 6.2 提交入网申请

在节点机新开终端（与守护进程使用同一权限账号）执行：

```sh
# Linux 需加 sudo；Windows 使用 .\acktierd.exe
sudo /opt/acktier/bin/acktierd up \
  --server https://203.0.113.10:15662 \
  --auth-key "<ENROLLMENT_KEY>"
```

首次提交后，节点会提示「等待 Owner 签名审批」。

### 6.3 审批设备并发布策略

1. 打开中心后台 `/admin/` → **入网申请（Join requests）**，核对设备的公钥与主机名，点击 **审核入网**，将其加入策略草稿（自动分配虚拟 IPv4/IPv6，可配置标签与 ACL）。
2. 在 **访问控制（Access controls）** 中配置 Allow/Deny，审阅策略后直接签名并发布。可信节点模式下，改为在配对节点编辑策略，用 `acktierd trusted-node apply` 签名发布。
3. 回到节点机再次执行入网（无需再传 `--auth-key`）：
   ```sh
   sudo /opt/acktier/bin/acktierd up --server https://203.0.113.10:15662
   ```

### 6.4 节点开机自启（Linux `systemd`）

入网验证通过后，可在 `acktierd` 启动参数直接加 `-server https://203.0.113.10:15662` 实现开机自动重连（无需保留 `--auth-key`），保存为 `/etc/systemd/system/acktierd.service`。**若中心使用私有 CA 且未将 `ca.crt` 导入系统信任库，请务必保留 `-tls-ca` 一行**（正规公网 CA 证书可删除该行）：

```ini
[Unit]
Description=AckTier Node Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/opt/acktier/bin/acktierd \
  -tun os \
  -state /var/lib/acktier/node/state.json \
  -owner-trust /var/lib/acktier/node/owner-trust.json \
  -tls-ca /var/lib/acktier/node/ca.crt \
  -server https://203.0.113.10:15662
Restart=on-failure
RestartSec=5
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

---

## 7. 日常使用与高级功能

### 7.1 常用 CLI 命令

```sh
acktierd status                         # 查看在线状态、本机虚拟 IP、NAT 类型、对端路径与延迟
acktierd ping <节点名或虚拟IP>            # 端到端数据面探测并查看当前走直连/跳板/中继
acktierd icmp-simulation                # 查看本机系统 Ping 模拟设置
acktierd icmp-simulation on 15 25       # 每次随机选择 15～25 毫秒
acktierd icmp-simulation off            # 恢复系统 Ping 的真实路径
acktierd netcheck                       # 检测 STUN 映射地址与 NAT 类型
acktierd down                           # 断开组网并恢复系统路由/DNS
```

也可以在节点页打开「系统 Ping 模拟」。此功能默认关闭，设置保存在本机，应用后立即生效。上下限均为 1～60000 的整数，单位为毫秒，两个值相同可指定固定延迟。仅模拟本机通过默认出口节点访问公网 IP 的系统 Ping，支持 IPv4 和 IPv6。组网 IP、子网 IP、`acktierd ping` 和应用内读数均保留真实延迟。即使子网路由覆盖公网地址，命中该路由的 Ping 也走真实路径。直连绕过的流量不参与模拟。

本机确认出口节点在线后生成模拟回包。模拟回包不能证明最终目标可达。出口节点标记离线或原出口路由失效后停止模拟回包。突然断网时，最近一次真实探测成功的结果最多沿用 1.5 秒。没有近期结果时会等待真实探测，实际用时可能超过所设上限。

### 7.2 多协议直连与公网跳板（Peer Mesh）

`acktierd` 默认同时支持 `udp`、`tcp`、`hy2`（Hysteria 2 over QUIC/UDP）和 `anytls`（AnyTLS over TLS/TCP）：
- 关闭某种传输只需传空地址，例如 `-tcp= -anytls=`。
- 在拥有公网 IP 的节点上固定监听两个复用端口并强制开启跳板中继：
  ```sh
  acktierd -tun os -relay-mode on \
    -udp :15664 -tcp :15664 \
    -hy2 :15665 -anytls :15665 \
    -state /var/lib/acktier/node/state.json \
    -owner-trust /var/lib/acktier/node/owner-trust.json \
    -tls-ca /var/lib/acktier/node/ca.crt \
    -server https://203.0.113.10:15662
  ```
  *(云防火墙放行 `15664` TCP+UDP 和 `15665` TCP+UDP 即可；正规公网 CA 证书可省略 `-tls-ca`。)*

### 7.3 子网路由与出口节点（Exit Node）

- **跨节点访问局域网子网（子网路由 + ACL 放行）**：
  让某个组网节点（例如 `ccs`）直接访问另一台网关节点（例如家里路由器 `192.168.110.0/24`）身后的未装客户端内网设备，无需在访问端敲任何命令，只需在签名策略中同时配置 **批准子网路由** 与 **子网 ACL 规则**（注意：「全网互通 / `autogroup:overlay`」和默认组网 ICMP 仅覆盖虚拟组网地址池，**不会自动放行局域网子网**，必须显式添加指向该子网的 ACL）：
  - **可信节点模式（OpenWrt / iStoreOS 路由器或桌面端界面）三步操作**：
    1. **填写网关子网路由**：打开可信节点的 AckTier 界面，进入 **「策略与 ACL」 → 「成员与入网审批」**，在「已授权全网成员」中找到网关节点，点击 **「编辑」**，在 **「批准的子网 / 出口路由（逗号分隔 CIDR）」** 中填入 `192.168.110.0/24`，点击 **「保存成员设置」**。
    2. **添加子网放行 ACL**：切到 **「ACL 访问规则」**，点击 **「新增规则」**（桌面端为 **「添加规则」**）：
       - **动作**：选 **「允许」**（`accept`）
       - **协议**：选 **「全部协议」**（`*`，同时放行 TCP / UDP / Ping；若只需开放特定端口可选 `TCP` 并填端口如 `22,80,443`）
       - **来源**：点选允许发起访问的节点（例如 `ccs`）
       - **目标**：在自定义 IP / CIDR 输入框填入 `192.168.110.0/24:*`（也可先在「主机别名」中为 `192.168.110.0/24` 定义别名如 `home-lan`，此处填 `home-lan:*`），点击 **「添加」 → 「保存规则」**。
    3. **签名下发**：点击右上角 **「签名并发布全网」 → 「确认签名并发布」**。发布后网关自动开启内核转发/NAT，`ccs` 自动装载通往 `192.168.110.0/24` 的路由，单向访问即刻生效。
  - **中心托管模式（控制中心 `/admin/` 后台）操作**：
    1. 网关节点可通过 `acktierd up --advertise-routes 192.168.110.0/24` 上报待批子网，或直接在 `/admin/` 的 **「节点」 → 「编辑路由设置」**（或策略草稿的成员编辑）中填入/勾选批准 `192.168.110.0/24`；
    2. 在 **「策略与 ACL」** 中点击 **「添加规则」**，添加 `来源: ccs`、`协议: *`、`目标: 192.168.110.0/24:*` 的允许规则；
    3. 点击 **「立即签名发布」**（保存并立即生效）。
- **配置出口节点**：
  1. 出口网关执行 `acktierd up --advertise-exit-node`，并在后台批准 `0.0.0.0/0`（和 `::/0`）及对应的 ACL（含出口 DNS 的 UDP 53 端口）。
  2. 客户端切换出口：
     ```sh
     acktierd exit-node <网关节点名>                         # 公网走出口，默认保留直连局域网
     acktierd exit-node --allow-lan-access=false <网关节点名> # 显式隔离本地局域网
     acktierd exit-node none                          # 取消出口节点
     ```
- **Linux 网关转发模式**：默认 `-exit-forwarding=auto` 自动优先启用内核原生转发 + `nftables` NAT，无条件时自动回退 userspace gVisor 网关。

### 7.4 MagicDNS 与 ACL 访问预览

- 在后台 **DNS** 页面可编辑草稿中的 MagicDNS 开关、后缀（默认 `ack.internal`）、上游 DNS 和签名 STUN 地址，经 Owner 签名发布后生效。
- 在 **访问控制 → 访问预览** 中可在不发真实流量的前提下，直接模拟任意来源 IP 到目标成员/IP/端口在「已发布策略 vs 草稿策略」下的放行/拒绝结论与命中的原始规则号。

### 7.5 使用反向代理托管域名证书（Lucky / 1Panel / 宝塔 / Caddy / Nginx）

如果服务器上已运行 **Lucky**、**1Panel**、**宝塔面板**、**Caddy**、**Nginx Proxy Manager (NPM)**、**原生 Nginx**、**Traefik** 或 **Cloudflare Tunnel**，无需单独给 `acktier-server` 配置证书文件，直接由反代在 `:443` 终止 TLS 并转发到本机单端口后端即可（纯公网 IP 无域名场景则推荐直接用内置 `-acme-hosts <PUBLIC_IP> -acme-tls-alpn 0.0.0.0:443`）：

```sh
acktier-server \
  -listen 127.0.0.1:15662 \
  -admin-listen same \
  -trusted-proxies loopback \
  -public-url https://vpn.example.com \
  -stun-public-host 203.0.113.10 \
  -stun 0.0.0.0:3478 \
  -stun-alt 0.0.0.0:3479 \
  -data /opt/acktier/data/server.sqlite
```

- 将反代前端 `https://vpn.example.com` 指向 `http://127.0.0.1:15662`，**开启 WebSocket 支持**并传递 `Host` 与 `X-Forwarded-Proto: https`。
- 节点控制流、WebSocket `/relay` 与管理后台 `https://vpn.example.com/admin/` 共用同一入口；客户端直接执行 `acktierd up --server https://vpn.example.com` 即可（无需端口号与 `-tls-ca`）。
- 管理台独立端口隔离、Docker 跨容器反代、`-config server.json` 启动方式及各面板/Caddy/Nginx/Traefik/Apache 现成模板（[`deploy/reverse-proxy/`](../deploy/reverse-proxy/README.md)）详见 **[反向代理部署指南](REVERSE_PROXY_ZH.md)**。

---

## 8. 常见问题排查

1. **启动 `acktier-server` 报错 `secfile: use a private state directory (0700)`**：
   - 执行 `chmod 700 /opt/acktier/data` 确保数据库目录仅运行用户可访问。
2. **节点提示无法连接中心 / 证书校验失败**：
   - 检查中心公网端口（如 `15662/TCP`）是否已在云防火墙放行；
   - 确认节点访问 URL 的主机名/IP 与中心 TLS 证书 SAN 完全一致；
   - 若中心使用私有 CA，确认节点已加 `-tls-ca /path/to/ca.crt`。
3. **节点在线但业务端口不通**：
   - 先用 `acktierd ping <对端>` 验证虚拟层连通性；
   - AckTier 默认拒绝所有流量（Default Deny），请在后台 **访问控制 → 访问预览** 检查是否已放行目标协议和端口，并确认新策略已由 Owner 签名发布。
4. **忘记后台密码或需要备份迁移**：
   - 备份前请停止 `acktier-server`，完整复制 `server.sqlite`（含 `-wal`/`-shm`/`-journal`）与 Owner 电脑上的 `signer.json`；详见 [Owner 控制与存储说明](OWNER_CONTROL.md)。

### 如何区分控制流量和中继流量

登录中心管理端后，可对当前租户的 `GET /admin/api/map-traffic` 取两次样本，用
`initMapBytes` 和 `broadcastMapBytes` 的差值分别衡量首图和广播图。字节数为响应体
实际写出量（使用压缩时为压缩后），不含保活、HTTP/TLS 开销和中继数据。
`perNodeTriggers` 给出各节点和发生变化的字段；多项变化可能合并为一次广播，
不能把每个触发都算作一份整图。租户运行时重启后计数归零。

Map 流健康时，节点每 4 分钟发送一次无变化心跳，省略已确认的链路列表；状态变化仍及时上报。
断流时每 15 秒发送心跳，重连后重新上报完整列表。空闲直连通常每 30 秒探测首选路径；
检测到 NAT 时，原生 UDP 改为每 15 秒保活。私网候选只允许直连 LAN
内的非本机地址；通配监听默认不上报常见容器桥和隧道接口。

连续一分钟没有业务流量后，无直连的对端约每 5 分钟扫描一次候选。已有直连但
抖动较大时，仍约每 30 秒保活首选路径，约每 5 分钟才探测备用路径。启动阶段
过后，未验证的候选按对端、地址、端口和传输协议独立退避：15、30、60、120、
240 秒，最长 300 秒。恢复业务时可以提前探测一轮；端点集合变化、本机切网或
活跃路径断开时会重新探测。这些间隔不限制业务数据或已建立 QUIC 连接的保活。

普通对端连续 15 分钟无业务收发后暂停直连与 mesh RTT 探测；选定出口、固定中继路径及近期
承载转发的下一跳继续维护。新业务会唤醒探测，策略允许时首包可立即走可用中继。
中继转发或无可用中心中继时，可在重新验证期间尝试上次已验证的直连端点；
写入失败或 15 秒内未确认即撤回。空闲期间保留已验证的协议能力供源路由使用，端点撤换或切网时撤回。
目标没有可用直连端点时，自动选路可唤醒通往目标的休眠第一跳中继，无需固定中继或启用中心数据转发。

空载时 mesh RTT 按上次**尝试**计时，丢包也会退避。只有对等中继可用时，
稳态最多每 5 分钟测一次；只有中心中继时不发 mesh RTT 探针。自建 STUN
确认公网映射稳定后每分钟检查一次，成功的 NAT 行为测量复用 2 分钟。切网后立即重新发现。
