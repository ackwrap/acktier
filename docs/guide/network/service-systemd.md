# 安装为 Linux systemd 服务

如果你希望自行掌控 `systemd` 单元文件、目录权限或端口能力授权（例如为公网跳板机或中心服务器定制配置），可按本页模板手动配置。

## 1. 节点服务（`acktierd.service`）

验证前台可以正常 `acktierd up` 并通信后，停止前台进程，创建 `/etc/systemd/system/acktierd.service`：

```ini
[Unit]
Description=AckTier Node Daemon
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
ExecStart=/opt/acktier/bin/acktierd \
  -tun os \
  -state /var/lib/acktier/node/state.json \
  -owner-trust /var/lib/acktier/node/owner-trust.json \
  -tls-ca /var/lib/acktier/node/ca.crt \
  -server https://203.0.113.10:15662
Restart=on-failure
RestartSec=5s
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

> [!NOTE]
> **说明**
>
> - **正式公网 CA 证书**：可删去 `-tls-ca` 这一行。
> - **新版中心托管入网码且已完成初次入网**：`state.json` 已自动固定 Owner 公钥，后续启动可保留原 `-state` 路径（无需保留 `-auth-key`）。
> - **公网跳板节点**：可在 `ExecStart` 中追加 `-relay-mode on -udp :15664 -tcp :15664 -hy2 :15665 -anytls :15665`。

启用并查看运行日志：

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now acktierd
sudo systemctl status acktierd
sudo journalctl -u acktierd -n 50 -f
```

## 2. 中心服务器（`acktier-server.service`）

中心服务器建议以非特权专用账号 `acktier` 运行，并确保 `/opt/acktier/data` 目录权限为 `0700`：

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

若启用了内置 ACME 且需要绑定 `:80` 或 `:443`，请将 `[Service]` 段的权限设置改为：

```ini
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
NoNewPrivileges=true
```

---

[← 返回中文专题文档目录](../../README.md)
