# 快速组网

本页带你用最少步骤让一台服务器或电脑通过 `acktierd` 加入已部署好的 AckTier 中心网络，并验证直连/中继连通性。

## 前提条件

- 已完成 [部署中心服务器](../center/deploy.md) 并获取中心节点接入地址（例如 `https://203.0.113.10:15662`）。
- 已从管理员处获得**入网申请码（Enrollment Key）**；若中心使用可信节点模式或旧版入网码，还需准备好 `trust.json`；若中心使用私有 CA，需准备好 `ca.crt`。

## 步骤一：启动节点守护进程

在第一台主机上启动 `acktierd`（使用新版中心托管入网码时可省略 `-owner-trust`，系统会在提交入网时自动固定码内携带的公钥；正规公网 CA 证书可省略 `-tls-ca`）：

### Linux

```sh
sudo install -d -m 0700 /var/lib/acktier/node
sudo /opt/acktier/bin/acktierd \
  -tun os \
  -state /var/lib/acktier/node/state.json \
  -owner-trust /var/lib/acktier/node/owner-trust.json \
  -tls-ca /var/lib/acktier/node/ca.crt
```

### Windows（管理员权限 PowerShell）

确保 `wintun.dll` 与 `acktierd.exe` 在同一目录：

```powershell
$NodeData = Join-Path $env:ProgramData 'AckTier\node\private'
New-Item -ItemType Directory -Force -Path $NodeData | Out-Null

& "C:\Program Files\AckTier\acktierd.exe" `
  -tun os `
  -state (Join-Path $NodeData 'state.json') `
  -owner-trust C:\AckTier\trust.json `
  -tls-ca C:\AckTier\ca.crt
```

## 步骤二：提交入网申请

保持守护进程运行，新开一个**相同权限**的终端提交入网申请：

```sh
sudo /opt/acktier/bin/acktierd up \
  --server https://203.0.113.10:15662 \
  --auth-key "<ENROLLMENT_KEY>" \
  --hostname nas
```

首次提交后，命令会返回「等待 Owner 签名审批」，同时记录本机 `NodeKey` 与协调凭据。

## 步骤三：在中心审核并签发策略

1. 打开中心管理后台 `/admin/` → **入网申请（Join requests）**，核对设备公钥与主机名后点击 **审核入网**，将其加入策略草稿（系统自动分配虚拟 IPv4/IPv6）。
2. 前往 **访问控制（Access controls）** 添加所需的 `accept` 规则（默认拒绝一切未放行端口）。
3. 审阅变更后点击签名并发布快照（可信节点模式则在配对节点运行 `acktierd trusted-node apply`）。

## 步骤四：完成入网并验证连通

回到节点机再次执行 `up`（此时不再需要 `--auth-key`）：

```sh
sudo /opt/acktier/bin/acktierd up --server https://203.0.113.10:15662
```

使用内置诊断命令检查节点状态、路径与端到端延迟：

```sh
acktierd status                   # 查看虚拟 IP、NAT 类型、对端传输协议与延迟
acktierd ping <对端名或虚拟IP>    # 验证端到端数据面往返（支持内存 TUN）
acktierd netcheck                 # 检测本机 STUN 映射地址与 NAT 类型
acktierd mesh                     # 查看多跳 Peer Mesh 选路成本表
```

## 本机单机多节点冒烟测试（可选）

如果只是想在一台电脑上快速测试两台节点打通，无需管理员权限或真实网卡：

1. 启动本地回环中心：
   ```sh
   ./bin/acktier-server -listen 127.0.0.1:8080 -admin-listen 127.0.0.1:8081 -stun= -stun-alt= -data=
   ```
2. 启动两个节点（各自使用独立 `-state` 与 `-api` 端口，并用 `-udp 127.0.0.1:0` 启用回环直连候选）：
   ```sh
   # 节点 1
   ./bin/acktierd -state ./data/n1.json -api 127.0.0.1:41921 -tun memory -upnp=false -lan-discovery=false -udp 127.0.0.1:0 -tcp= -hy2= -anytls=
   # 节点 2
   ./bin/acktierd -state ./data/n2.json -api 127.0.0.1:41922 -tun memory -upnp=false -lan-discovery=false -udp 127.0.0.1:0 -tcp= -hy2= -anytls=
   ```
3. 分别设置 `ACKTIER_API=http://127.0.0.1:41921` 和 `http://127.0.0.1:41922` 执行 `acktierd up`、`status` 和 `ping` 即可。

---

[← 返回中文专题文档目录](../../README.md)
