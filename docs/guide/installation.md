# 安装 CLI（`acktierd`）

`acktierd` 是统一的跨平台节点守护进程与命令行工具，负责管理虚拟网卡（TUN）、建立加密隧道、运行 STUN/打洞与多跳路由，并提供 `up`、`status`、`ping`、`exit-node`、`service` 等子命令。

## Linux 安装准备

### 1. 检查系统环境

系统 TUN 模式需要 `/dev/net/tun` 设备与 `CAP_NET_ADMIN` 权限；若需使用子网路由、出口节点或策略路由，请确保系统已安装 `ip`（`iproute2`）与 `nft`（`nftables`）：

```sh
test -c /dev/net/tun && echo "TUN ready"
command -v ip nft
```

### 2. 安装二进制与初始化私有目录

建议将可执行文件放入 `/opt/acktier/bin`，并为节点状态与信任文件建立权限为 `0700` 的私有目录（`acktierd` 会拒绝在不安全的共享目录中保存私钥）：

```sh
sudo install -d -m 0755 /opt/acktier/bin
sudo install -d -m 0700 /var/lib/acktier/node
# 将下载或编译得到的 acktierd 复制到 /opt/acktier/bin/acktierd 并赋予可执行权限
sudo chmod 755 /opt/acktier/bin/acktierd
```

可将 `/opt/acktier/bin` 加入系统 `PATH`（或软链至 `/usr/local/bin/acktierd`）以便直接调用。

## Windows 安装准备

1. 解压 Windows 客户端发布包（例如至 `C:\Program Files\AckTier\`）。
2. **确认 `wintun.dll` 与 `acktierd.exe` 处于同一目录**（发布包已默认包含匹配架构的官方 Wintun 驱动动态库）。
3. 创建受保护的状态目录（仅管理员和 `SYSTEM` 可访问）：

```powershell
$NodeData = Join-Path $env:ProgramData 'AckTier\node\private'
New-Item -ItemType Directory -Force -Path $NodeData | Out-Null
```

4. 在**以管理员身份运行**的 PowerShell 中启动 `acktierd.exe`（系统 TUN 与 WFP 防泄漏规则均需管理员权限）。

## macOS 安装准备

macOS 版本目前可通过源码编译生成原生二进制（需 Go 1.27.4+）：

```sh
go build -trimpath -ldflags='-s -w' -o bin/ ./cmd/...
```

在 macOS 上运行时：
- `acktierd` 使用内核自带的 `utun` 驱动，系统会自动分配如 `utun4`、`utun5` 的网卡名称，无需额外安装第三方内核扩展。
- 系统 TUN 与全局出口节点需要通过 `sudo` 获取 root 权限。

## 无特权 / 容器环境测试（内存网卡模式）

在没有 `/dev/net/tun` 设备或无管理员权限的容器、CI 与本机多开测试环境中，可以启用纯内存网卡模式启动：

```sh
acktierd -tun memory -upnp=false -lan-discovery=false
```

在该模式下：
- 不会修改宿主机路由表、DNS 或系统防火墙。
- 可以使用 `acktierd ping <节点名或虚拟IP>` 验证端到端加密通道与 ACL 策略是否生效。
- 如需让本地业务进程直接访问组网服务，推荐配合 [无 TUN 模式（免 Root 权限）](./network/no-tun.md) 中的 `pkg/acknet` 使用。

---

[← 返回中文专题文档目录](../README.md)
