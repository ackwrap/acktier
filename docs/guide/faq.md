# 常见问题

## 启动与连接类

### 1. 启动 `acktier-server` 或 `acktierd` 报错 `secfile: use a private state directory (0700)`

出于私钥与状态安全考虑，AckTier 要求数据/状态文件所在目录仅允许运行用户自身访问。

- **Linux / macOS**：将状态目录权限设为 `0700`，并确保归属运行服务账号：
  ```sh
  sudo install -d -m 0700 -o acktier -g acktier /opt/acktier/data
  ```
- **Windows**：确保状态目录位于受保护路径（如 `C:\ProgramData\AckTier\...` 或服务账号的 `%LOCALAPPDATA%`），仅授权 `SYSTEM`、Administrators 与运行账号访问。

### 2. 节点提示无法连接中心 / TLS 证书校验失败

请依次检查以下 3 项：
1. **端口与防火墙**：确认中心 `-listen` 端口（如 `15662/TCP`）已在云安全组与宿主机防火墙放行。
2. **主机名匹配**：节点 `--server` / `-server` URL 中的域名或 IP 必须与中心 TLS 证书的 SAN（Subject Alternative Name）完全一致。
3. **私有 CA 信任**：若中心使用自签私有 CA 证书，请确保节点启动时传入 `-tls-ca /path/to/ca.crt`（或设置环境变量 `ACKTIER_TLS_CA`），或已将 `ca.crt` 安装至系统受信任根证书库。

### 3. 节点提示「等待审批（Pending approval）」

**免入网码申请可以先提交，正式入网仍需签名审批。** `trust.json` 保存 Owner 的公开验签信息，不是入网码，也不含私钥。v0.1.1 的 `acktierd up` 会在提交前检查这份信任信息。若接入程序只需把节点放入待审队列，可以使用[中心现有的免码申请接口](../OWNER_CONTROL.md#submit-only-without-activating-the-node)，不需要重建中心或节点守护进程。

待审节点尚未获得虚拟地址或网络访问权限：

1. 若使用**中心托管模式**：登录 `/admin/` → **入网申请（Join requests）**，核对节点公钥无误后点击 **审核入网** 加入草稿，随后前往发布策略完成 Ed25519 签名。
2. 若使用**可信节点模式**：在配对的可信节点运行 `acktierd trusted-node requests` 查看申请，将其加入 `policy.json` 后执行 `acktierd trusted-node apply` 签发。
3. 签发完成后，在节点机保留原 `-state` 文件。尚未固定 Owner 公钥的节点先导入 Owner 提供的 `trust.json`，再运行 `acktierd up --server <中心地址>`，无需传 `--auth-key`。

## 网络与数据面类

### 4. 节点显示在线，但业务端口（如 SSH / SMB / HTTP）访问不通

1. **验证虚拟层连通性**：先执行 `acktierd ping <对端节点名或虚拟IP>`，确认隧道本身可达。
2. **检查 ACL 策略（最常见原因）**：AckTier 默认执行 **Default Deny（默认拒绝所有流量）**，没有显式 `accept` 规则的端口一律丢弃。请在中心 `/admin/` → **访问控制 → 访问预览** 输入源地址、目标与端口，检查已发布策略的放行结论与命中的规则号。
3. **检查目标本机监听与防火墙**：确认目标服务未只绑定 `127.0.0.1`，且目标主机本地防火墙放行了来自 `acktier` 虚拟网卡或 `10.77.x.x` 网段的请求。

### 5. 系统 TUN 启动失败怎么办？

- **Windows**：确认在**管理员权限**终端中运行，且与架构匹配的 `wintun.dll` 与 `acktierd.exe` 放在同一目录。若同一台电脑运行多个实例，请使用 `-ifname` 指定不同的虚拟网卡名。
- **Linux**：确认 `/dev/net/tun` 字符设备存在，且运行进程拥有 `CAP_NET_ADMIN` 权限（`sudo` 或 systemd 授权），并已安装 `iproute2`（`ip` 命令）。
- **无特权测试**：若仅需验证控制面和连通性，可加 `-tun memory` 启动，并用 `acktierd ping` 测试。

### 6. 如何查看当前流量是直连、Peer 跳板还是中心中继？

运行以下命令即可看到每条链路使用的传输协议（`udp` / `hy2` / `tcp` / `anytls`）、实时 RTT、抖动丢包与当前路径类型：

```sh
acktierd status
acktierd ping <对端节点名或虚拟IP>
acktierd mesh
```

## 运维与恢复类

### 7. 忘记 Web 后台管理员密码怎么办？

密码以加盐 Argon2id 哈希保存在中心 SQLite 数据库中。重置密码**必须先停止中心进程**（运行中的进程持有 SQLite 独占锁），然后传入相同的 `-data` 路径执行重置：

```sh
sudo systemctl stop acktier-server
sudo -u acktier /opt/acktier/bin/acktier-server reset-password -data /opt/acktier/data/server.sqlite
sudo systemctl start acktier-server
```

重置后生成的新密码会写入 `-credentials-file` 指定的私密凭证文件（或在 `-admin-password-file` 模式下读取指定文件），并立即使所有旧浏览器会话失效。

### 8. 中心服务器短暂宕机或断网，已有组网连接会断吗？

不会立即中断。节点会保留最近一次通过验签的策略快照并继续使用直连或 Peer Mesh 通信，默认控制租约有效期为 **4 小时**（可通过 `-control-lease-ttl` 调整，最低 `1m`，且受签名快照本身的到期时间限制，默认签名有效期 7 天）。中心恢复后，节点会自动重连同步最新状态。

---

[← 返回中文专题文档目录](../README.md)
