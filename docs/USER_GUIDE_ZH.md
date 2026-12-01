# AckTier 完整使用与部署指南（中文）

> English version: [User & Deployment Guide (English)](USER_GUIDE.md)

**AckTier** 是用 Go 编写的跨平台去中心化信任 Mesh 虚拟组网系统。它采用「**中心协调 + 所有者（Owner）离线签名授权 + 端到端加密多协议直连/多跳中继**」架构：中心服务器只负责信令、STUN、中继和分发策略，**不持有签名私钥**，所有成员准入、虚拟 IP、ACL 访问控制与路由批准均由你在本地 Owner 设备上离线签名生效。

---

## 1. 核心组件与角色

AckTier 一共只需要两个独立可执行程序（单文件无运行时依赖）：

| 可执行文件 | 角色 | 部署位置 | 核心职责 |
| --- | --- | --- | --- |
| `acktier-server` | 中心服务器 | 公网/内网 VPS | 节点控制流（HTTPS）、中心中继、双端口 STUN、Web 管理台 `/admin/` |
| `acktierd` | 节点守护进程 + 控制/签名 CLI | 接入设备 + Owner 电脑 | 直接运行（`acktierd [参数]`）启动节点（系统 TUN、X25519 + AES-256-GCM 端到端加密、UDP/TCP/HY2/AnyTLS、Peer Mesh、子网/出口网关）；带子命令（`acktierd up/status/ping/exit-node/owner ...`）执行节点控制与 Owner 离线签名 |

### 获取二进制程序

- **方式 A（推荐）：下载预编译发布包**
  - 前往 [GitHub Releases](https://github.com/ackwrap/acktier/releases) 下载对应平台包：
    - 中心包：`acktier-center-<版本>-<系统>-<架构>`（含 `acktier-server`、`acktierd`）
    - 客户端包：`acktier-client-<版本>-<系统>-<架构>`（含 `acktierd`；Windows 包已附带匹配架构的 `wintun.dll`）
  - 下载同版本 `SHA256SUMS.txt` 校验完整性后再解压。
- **方式 B：源码编译**（需要 Go 1.27.4+）：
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
| **方案 1：域名证书 / 外部 PEM 文件**（`-tls-cert` + `-tls-key`） | 有域名（`acme.sh` / `certbot` / 云厂商免费证书）或企业已有 PKI | 否（证书由外部签好，中心只开 `15662` 等端口） | 正规 CA 不需要；私有 CA 需要 | **生产首选** |
| **方案 2：私有自签 CA 证书**（`-tls-cert` + `-tls-key`） | 纯 IP 部署、无域名、且不想或无法开放 `80`/`443` | **否**（完全不占 `80`/`443`） | 需要分发 `ca.crt` 给节点 | **纯 IP 稳妥方案** |
| **方案 3（可选临时/便捷功能）：内置 ACME 自动签发**（`-acme-hosts`） | 公网 IP 或域名希望零外部工具自动签发 Let's Encrypt 证书 | **是**（需公网可达 `80/TCP` 或 `443/TCP`） | 不需要（系统原生信任） | **可选增强** |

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

---

## 5. 初始化 Owner 根信任与首次绑定

选择一台**你信任的个人电脑或离线管理机**作为 Owner 签名机（不要把 `signer.json` 放在公网中心服务器上）：

1. **生成 Owner 根密钥对**：
   ```sh
   # Linux / macOS
   ./acktierd owner init --dir ~/.local/state/acktier-owner
   ```
   ```powershell
   # Windows PowerShell
   .\acktierd.exe owner init --dir "$env:LOCALAPPDATA\AckTier\owner"
   ```
   目录下会生成两个文件：
   - `trust.json`：**公开根信任文件**（需要上传给中心，并分发给所有节点）。
   - `signer.json`：**绝密签名私钥**（永远只留在 Owner 电脑并做好离线备份，切勿上传）。

2. **在 Web 后台绑定根信任**：
   - 登录 `/admin/`，首次进入会显示根信任绑定向导。
   - 上传 `trust.json`，核对屏幕上的 SHA-256 网络指纹与公钥，确认绑定。
   - *(无界面自动化部署也可在中心启动参数直接加 `-owner-trust /path/to/trust.json`。)*

3. **创建入网申请码（Enrollment Key）**：
   - 进入后台 **设置（Settings）→ 入网申请码**，点击生成申请码（可选单次或可复用、设置有效期）。
   - 申请码明文**仅显示一次**，请妥善复制并连同 `trust.json`（若中心使用私有 CA，另附 `ca.crt`）通过可信渠道交给待接入设备。

---

## 6. 部署节点并接入组网（`acktierd`）

### 6.1 启动节点守护进程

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

### 6.3 审批设备、离线签名与发布策略

1. 打开中心后台 `/admin/` → **入网申请（Join requests）**，核对设备的公钥与主机名，点击 **审核入网**，将其加入策略草稿（自动分配虚拟 IPv4/IPv6，可配置标签与 ACL）。
2. 在 **访问控制（Access controls）** 中按需配置 Allow/Deny 规则（支持可视化编辑、策略 JSON 与**访问预览**模拟校验），然后进入 **审阅与导出** 下载完整 `policy.json`。
3. 把 `policy.json` 拿到 **Owner 电脑** 上离线签名：
   ```sh
   ./acktierd owner sign --dir ~/.local/state/acktier-owner --policy ./policy.json
   ```
   命令会在 Owner 目录下生成签名产物 `authorization.json`。
4. 回到后台 **签名授权发布（Publish authorization）**，上传 `authorization.json` 并发布。
5. 回到节点机再次执行入网（无需再传 `--auth-key`）：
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
acktierd netcheck                       # 检测 STUN 映射地址与 NAT 类型
acktierd down                           # 断开组网并恢复系统路由/DNS
```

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

- **宣告内网子网**：
  ```sh
  acktierd up --advertise-routes 192.168.10.0/24
  ```
  随后在后台 **设备 → 该设备详情 → 编辑路由设置**（或设备表行末 `⋯ → 编辑路由设置`）勾选批准并经 Owner 签名发布。
- **配置出口节点**：
  1. 出口网关执行 `acktierd up --advertise-exit-node`，并在后台批准 `0.0.0.0/0`（和 `::/0`）及对应的 ACL（含出口 DNS 的 UDP 53 端口）。
  2. 客户端切换出口：
     ```sh
     acktierd exit-node <网关节点名>                   # 全局流量走出口节点
     acktierd exit-node <网关节点名> --allow-lan-access # 保留本地局域网直连
     acktierd exit-node none                          # 取消出口节点
     ```
- **Linux 网关转发模式**：默认 `-exit-forwarding=auto` 自动优先启用内核原生转发 + `nftables` NAT，无条件时自动回退 userspace gVisor 网关。

### 7.4 MagicDNS 与 ACL 访问预览

- 在后台 **DNS** 页面可编辑草稿中的 MagicDNS 开关、后缀（默认 `ack.internal`）、上游 DNS 和签名 STUN 地址，经 Owner 签名发布后生效。
- 在 **访问控制 → 访问预览** 中可在不发真实流量的前提下，直接模拟任意来源 IP 到目标成员/IP/端口在「已发布策略 vs 草稿策略」下的放行/拒绝结论与命中的原始规则号。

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
