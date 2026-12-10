# 下载与校验

AckTier 提供开箱即用的单文件预编译发布包（无需安装 Go 运行时），同时也支持从源码自行编译。

## 预编译包选择

Linux 桌面用户（x86-64，glibc 2.38 或更新版本）可以从发布页下载带界面的
`acktier-desktop`。核对 `SHA256SUMS.txt` 后，Debian/Ubuntu 使用
`sudo apt install ./acktier-desktop-v0.2.6-linux-amd64.deb`，Fedora 系使用
`sudo dnf install ./acktier-desktop-v0.2.6-linux-amd64.rpm`。安装后从应用菜单
打开 **AckTier**，也可以运行 `acktier-desktop`。免安装版仍提供 `.tar.gz`。

前往 [GitHub Releases](https://github.com/ackwrap/acktier/releases) 下载与目标主机角色及架构对应的压缩包和同版本的 `SHA256SUMS.txt`：

| 角色 | 文件名前缀 | 包含内容 |
| --- | --- | --- |
| 部署中心服务器 | `acktier-center-` | `acktier-server` 与 `acktierd` |
| 设备接入组网 | `acktier-client-` | `acktierd`（Windows 包已内置对应架构的 `wintun.dll` 及其许可证） |

支持的操作系统与 CPU 架构后缀如下：

| 文件名后缀 | 操作系统 | CPU 架构 |
| --- | --- | --- |
| `windows-amd64.zip` / `linux-amd64.tar.gz` | Windows / Linux | 64 位 x86（`x86_64` / Intel / AMD） |
| `windows-arm64.zip` / `linux-arm64.tar.gz` | Windows / Linux | 64 位 ARM（`aarch64` / ARM64） |
| `windows-386.zip` / `linux-386.tar.gz` | Windows / Linux | 32 位 x86（`i386`–`i686`） |

> [!TIP]
> **如何确认设备架构**
>
> - **Windows**：打开 **设置 → 系统 → 系统信息** 查看系统类型。
> - **Linux**：执行 `uname -m`，其中 `x86_64` 对应 `amd64`，`aarch64` 对应 `arm64`，`i386`~`i686` 对应 `386`。

## 校验完整性并解压

以下示例以 `v1.2.3` 与 `amd64` 为例，请替换为实际下载的版本号与架构。

### Windows PowerShell

将压缩包与 `SHA256SUMS.txt` 放在同一目录，核对 SHA-256 哈希一致后，在**管理员权限**的 PowerShell 中解压到 `Program Files`：

```powershell
$Version = 'v1.2.3'
$Role = 'client'  # 部署中心服务器时改为 'center'
$Name = "acktier-$Role-$Version-windows-amd64"

Get-FileHash -Algorithm SHA256 -LiteralPath ".\$Name.zip"
Select-String -SimpleMatch "$Name.zip" -LiteralPath .\SHA256SUMS.txt

$InstallRoot = Join-Path $env:ProgramFiles 'AckTier'
Expand-Archive -LiteralPath ".\$Name.zip" -DestinationPath $InstallRoot
$Bin = Join-Path $InstallRoot $Name
```

### Linux Shell

先使用 `sha256sum` 校验，再解压至 `/opt/acktier`：

```sh
version=v1.2.3
role=client  # 部署中心服务器时改为 center
name="acktier-$role-$version-linux-amd64"

sha256sum --ignore-missing --check SHA256SUMS.txt
sudo install -d -m 0755 /opt/acktier
sudo tar -xzf "$name.tar.gz" -C /opt/acktier
bin="/opt/acktier/$name"
```

## 从源码编译

如需体验最新代码或针对 macOS、MIPS/RISC-V 等特定平台交叉编译，请先准备 **Go 1.27.4 或更高版本**，然后在仓库根目录执行：

```sh
go build -trimpath -ldflags='-s -w' -o bin/ ./cmd/...
```

构建完成后会在 `bin/` 目录下同时生成 `acktier-server` 与 `acktierd` 两个可执行文件。

如果只需要针对特定系统交叉编译节点端（例如 OpenWrt ARM64 路由器）：

```sh
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o acktierd ./cmd/acktierd
```

---

[← 返回中文专题文档目录](../README.md)
