# 一键安装系统服务（`acktierd service`）

`acktierd` 内置跨平台系统服务管理子命令，无需手写复杂的服务脚本即可将节点安装为后台开机自启服务（支持 Windows Service、Linux systemd 与 macOS launchd），并配置安全的内核级 IPC（Windows Named Pipe / Unix Domain Socket）。

> [!TIP]
> **先验证再安装**
>
> 建议先在前台完成一次入网审批，确认 `state.json` 已保存中心颁发的授权凭据后，再将其安装或导入为系统服务。

## 常用服务管理子命令

```sh
# 安装并启动系统服务
acktierd service install [flags]

# 查看当前服务运行状态、IPC 端点、状态文件路径与日志路径（支持 --json）
acktierd service status [--json]

# 日常重启：让运行中的 daemon 重新加载设置，等待新实例接回，无需再次提权。
acktierd restart

# 启停、重启或卸载服务
acktierd service start
acktierd service stop
acktierd service restart
acktierd service uninstall   # 或 remove
```

## `service install` 核心参数

| 参数 | 说明 |
| --- | --- |
| `--state <路径>` | 系统级持久化节点状态文件路径（默认使用平台系统服务目录） |
| `--ipc <端点>` | 内核 IPC 端点（Windows 默认为 Named Pipe，Linux/macOS 为 Unix Socket） |
| `--server <URL>` | 中心节点控制地址，开机启动后自动重连 |
| `--auth-key <KEY>` | 可选的入网码（留空则为无码入网） |
| `--hostname <名称>` | 可选的节点主机名 |
| `--insecure-http` | 允许非回环连接明文 HTTP 中心（仅实验环境） |
| `--tun auto\|os\|memory` | 虚拟网卡模式（默认 `auto`） |
| `--require-joined` | 要求目标 `--state` 必须已完成入网审批才允许安装与启动 |
| `--import-enrollment <路径>` | 从先前在用户前台测试完成的 `state.json` 导入已入网凭据，并自动开启 `--require-joined` |

任何额外需要透传给守护进程的 flag（例如 `-tls-ca /path/to/ca.crt` 或 `-relay-mode=on`），可以直接追加在 `acktierd service install` 命令行的末尾。

## 典型用法示例

### 场景 A：将已完成入网的状态导入为系统服务

假设你在测试时已经在 `./data/node.json` 完成了审批，现在直接将其注册为开机自启系统服务：

```sh
sudo /opt/acktier/bin/acktierd service install \
  --import-enrollment ./data/node.json \
  --server https://203.0.113.10:15662 \
  -- -tls-ca /var/lib/acktier/node/ca.crt
```

### 场景 B：检查服务状态

```sh
acktierd service status
```

输出会明确列出 `Service` 后端类型、`Installed`、`State`、`IPC`、`StateFile` 与 `LogFile` 路径，方便快速排查后台运行情况。

---

[← 返回中文专题文档目录](../../README.md)
