# 升级与卸载

本页说明如何在不丢失节点身份与组网权限的前提下安全升级 AckTier，以及如何彻底移除退役节点。

## 1. 协调升级指南

> [!WARNING]
> **版本协同建议**
>
> 当涉及中心中继、加密出口 DNS 或 Peer Mesh 转发帧协议变更时，请按照 Release Notes 的说明**协同升级中心服务器与参与转发的节点**，避免多跳中继或出口 DNS 因协议版本差异无法互通。

### 升级步骤

1. **停止待升级的服务进程**：
   - Linux：`sudo systemctl stop acktier-server` 或 `sudo systemctl stop acktierd`（若使用 `acktierd service` 安装则执行 `acktierd service stop`）。
   - Windows：停止对应的任务计划任务或执行 `acktierd.exe service stop`。
2. **备份关键状态（重要）**：
   - **中心服务器**：完整备份 `server.sqlite`（包含同级的 `-wal`、`-shm`、`-journal` 文件），并在中心托管模式下同时备份 `managed-signer.json`。
   - **节点端**：备份 `-state` 指定的 `state.json` 与 `owner-trust.json`。
   - **可信节点**：备份可信节点私钥与签名目录（`./data/trusted-node/`）。
3. **验证并替换二进制文件**：
   - 按照 [下载与校验](./download.md) 校验新版 `SHA256SUMS.txt` 并解压。
   - **Windows 客户端注意**：请将新版包内的 `wintun.dll` 与新版 `acktierd.exe` 一并替换到同一目录。
   - （统一的新版二进制名称为 `acktierd`，取代了早期的 `acktier-node` 与 `acktier`。）
4. **保持原有状态路径重启**：
   - 保持原有的 `-state`、`-owner-trust`、`-data` 与启动参数不变直接启动服务。节点会自动沿用既有密钥与授权快照，**无需重新审批**。
5. **升级后验证**：
   - 运行 `acktierd status` 与 `acktierd ping <对端>`，并确认业务端口及 `/admin/` 拓扑状态正常。

## 2. 安全下线与卸载节点

### 1. 吊销设备成员资格

对于永久退役或遗失的设备，切勿仅仅卸载客户端——请务必从网络策略中**吊销其成员资格**：
- 在中心托管模式 `/admin/`（或可信节点 `policy.json`）中移除该成员节点，重新签名并发布新版本授权快照。
- 全网在线节点收到新快照后，会立即拒绝来自该退役节点的任何隧道数据包。

### 2. 清理本机状态与服务

```sh
# 1. 断开组网并恢复系统路由/DNS
acktierd down

# 2. 若已安装为系统服务，卸载之
acktierd service uninstall
```

随后停止残留进程、删除程序安装目录；在确认不需要保留历史密钥与数据后，再删除状态目录（如 `/var/lib/acktier/` 或 `%ProgramData%\AckTier\`）。

---

[← 返回中文专题文档目录](../README.md)
