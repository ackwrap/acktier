# 命令行工具组网总览

`acktierd` 将节点守护进程（Daemon）与日常控制、诊断、管理 CLI 合为单一可执行文件：
- 不带子命令或使用 `acktierd daemon [flags]` 启动节点守护进程（创建 TUN 设备、监听多协议端口并维护与中心的控制流）。
- 使用 `acktierd up / down / status / ping / mesh / netcheck / exit-node / service ...` 通过本机受 Bearer Token 保护的回环 LocalAPI（默认 `http://127.0.0.1:41920` 或系统 IPC）向守护进程下发指令。

## 学习路径推荐

1. **首次跑通两台设备互联**：阅读 [快速组网](./network/quick-networking.md)。
2. **在浏览器管理成员与规则**：阅读 [使用 Web 控制台组网](./network/web-console.md)。
3. **穿透家庭/公司局域网段**：阅读 [子网代理（点对网）](./network/subnet-router.md) 与 [出口节点（Exit Node）](./network/exit-node.md)。
4. **公网跳板与跨网链路优化**：阅读 [多协议直连与 Peer Mesh](./network/transports-and-mesh.md) 和 [NAT 穿透与漫游优化](./network/nat-and-roaming.md)。
5. **权限与安全配置**：阅读 [ACL 访问控制](./network/acl.md)、[魔法 DNS（MagicDNS）](./network/magic-dns.md) 与 [无 TUN 模式（免 Root 权限）](./network/no-tun.md)。
6. **生产环境后台常驻**：阅读 [一键安装系统服务](./network/service-install.md)、[Linux systemd 服务](./network/service-systemd.md) 或 [Windows 任务计划与服务](./network/service-windows.md)。
7. **查阅全部参数**：阅读 [命令行参数与配置参考](./network/cli-reference.md)。

---

[← 返回中文专题文档目录](../README.md)
