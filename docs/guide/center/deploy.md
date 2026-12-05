# 安装与运行中心（`acktier-server`）

本页介绍如何在 Linux 服务器或 Windows 主机上部署 `acktier-server`，并安全地完成初始化与运维备份。

> [!NOTE]
> **TLS 前置说明**
>
> 除本机回环（`127.0.0.1`）外，中心控制监听与远程管理台均强制使用 TLS。请先参照 [TLS 证书与内置 ACME](./tls-acme.md) 准备好域名证书、私有 CA 证书或决定启用内置 ACME。

## Linux 部署流程（`systemd`）

以下以公网主机 `203.0.113.10`（或域名 `mesh.example.com`）、端口 `15662` / `15663` 为例。

### 1. 创建运行用户与私密目录

创建无登录权限的系统服务账号 `acktier`，并准备目录权限（数据库目录必须为 `0700`）：

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin acktier 2>/dev/null || true
sudo install -d -m 0755 /opt/acktier/bin /opt/acktier/tls
sudo install -d -m 0700 -o acktier -g acktier /opt/acktier/data
```

将 `acktier-server`（以及可选的 `acktierd`）放入 `/opt/acktier/bin/` 并设为 `0755`；将服务端证书 `server.crt`（或 `fullchain.pem`）与私钥 `server.key`（或 `privkey.pem`）放入 `/opt/acktier/tls/`，并将私钥权限设为 `0600`、属主设为 `acktier`。

### 2. 配置 `systemd` 服务

创建 `/etc/systemd/system/acktier-server.service`（`-public-host` 填写节点实际连接的域名或公网 IP；如需公网直连管理台可将 `-admin-listen` 改为 `:15663`）：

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

启动服务并设为开机自启：

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now acktier-server
sudo systemctl status acktier-server
```

> [!TIP]
> **无界面自动化初始化**
>
> 如果不需要通过 Web 向导选择签名模式，可在 `ExecStart` 中追加 `-managed-owner`，中心将在首次启动时直接以**中心托管模式**完成初始化（首次生成后，后续重启会自动加载 `managed-signer.json`）。

持久化中心默认内嵌一个组网节点，需要系统 TUN（Linux 上需 `/dev/net/tun` 和 `CAP_NET_ADMIN`；Windows 上需以管理员权限运行）。新网络首次签发时，中心自动成为第一个成员，取配置地址池的首个可用 IPv4；无需另启 `acktierd` 或申请入网码。只想运行控制和中继、或主机没有系统 TUN 时，请传入 `-center-node=false`。升级已有网络不会抢占或移动已签发的地址。

### 3. 获取初始密码并登录 `/admin/`

首次启动时，中心会随机生成高强度管理员密码并写入 `-credentials-file` 指定的文件（仅属主可读）：

```sh
sudo cat /opt/acktier/data/server-credentials.json
```

- **推荐方式：SSH 隧道访问（后台不暴露公网）**：
  在本地电脑执行端口转发：
  ```sh
  ssh -L 15663:127.0.0.1:15663 <用户>@203.0.113.10
  ```
  然后在浏览器打开 `https://127.0.0.1:15663/admin/` 登录（若使用域名/IP 证书，本地可通过 hosts 将证书域名指向 `127.0.0.1` 或确认证书提示）。
- **公网直连方式**（仅当 `-admin-listen :15663` 时）：
  浏览器访问 `https://203.0.113.10:15663/admin/` 或 `https://mesh.example.com:15663/admin/`。

## Windows 部署示例

在受保护的数据目录下运行 `acktier-server.exe`：

```powershell
$CenterData = Join-Path $env:LOCALAPPDATA 'AckTier\center\private'
New-Item -ItemType Directory -Force -Path $CenterData | Out-Null

& "C:\Program Files\AckTier\acktier-server.exe" `
  -listen :15662 `
  -admin-listen 127.0.0.1:15663 `
  -public-host 203.0.113.10 `
  -stun :15662 `
  -stun-alt :15663 `
  -tls-cert C:\AckTier\tls\server.crt `
  -tls-key C:\AckTier\tls\server.key `
  -data (Join-Path $CenterData 'server.sqlite') `
  -credentials-file (Join-Path $CenterData 'server-credentials.json')
```

## 存储、备份与密码重置

### 数据存储与安全备份

- 默认数据库路径为 `./data/center/server.sqlite`（生产环境请显式通过 `-data` 指定持久路径；`-data=` 为纯内存测试模式）。
- **备份方法**：务必先停止 `acktier-server`，再完整复制 `server.sqlite` 及其同级 SQLite 日志文件（`-wal`、`-shm`、`-journal`）；在**中心托管模式**下，还必须一并备份同目录的 `managed-signer.json`（缺失匹配的签名密钥时托管中心将拒绝启动）。

### 离线重置管理员密码

由于运行中的中心进程对 SQLite 数据库持有独占锁，重置管理员密码时必须**先停服**并传入一致的 `-data` 路径：

```sh
sudo systemctl stop acktier-server
sudo -u acktier /opt/acktier/bin/acktier-server reset-password -data /opt/acktier/data/server.sqlite
sudo systemctl start acktier-server
```

如需指定自定义密码而非随机生成，可配合 `-admin-password-file <密码文件路径>` 使用。密码重置后，所有历史 Web 会话立即失效。

---

[← 返回中文专题文档目录](../../README.md)
