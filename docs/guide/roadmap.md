# 路线图（Roadmap）

AckTier 的设计汲取了中心化控制协调（地址分配、ACL、MagicDNS）与去中心化多传输 Mesh 路由的优势，同时坚持将成员与策略的签发权保留在所有权（Owner）手中。

## 阶段演进与当前进展

### Phase 1：基础加密组网（已完成）
- 完成 Go 工程结构、控制面消息（`pkg/types`）与二进制数据面帧协议（`pkg/protocol`）。
- 实现基于 SQLite 的中心服务器、入网申请码、虚拟地址分配、NDJSON NetMap 流与中心回退中继。
- 实现跨平台 `acktierd`（Windows Wintun / Linux TUN / macOS utun）与基础加密通道。

### Phase 2：NAT 穿透与多协议传输（已完成）
- 实现双端口 STUN 类型检测、L2 局域网发现与 UPnP/NAT-PMP 自动端口映射。
- 实现 `CallMeMaybe` 双向协同打洞与对称 NAT 邻近端口预测。
- 原生支持 `UDP`、`HY2`、`TCP` 与 `AnyTLS` 四种传输协议，统一探测 RTT/抖动/丢包并自动切路。

### Phase 3：多跳 Peer Mesh 中继（已完成）
- 实现节点跳板资格判定（`auto` / `on` / `off`）与密文多跳路由头转发。
- 基于最近探测实时汇报链路质量，运行最多 4 跳的有界 Dijkstra 最短路径与劣化绕行。

### Phase 4：路由、MagicDNS 与有状态 ACL（已完成）
- 结合 gVisor userspace 网络栈与 Linux 原生 `nftables` 自动切换，提供子网代理与出口节点（含 WFP / `systemd-resolved` 防泄漏）。
- 提供保留 `.53` / `::53` 地址的本地 MagicDNS 解析与基于所有权签名的 Default-Deny 有状态包过滤。

### Phase 5：控制台与全平台客户端（已可用并持续完善）
- 完成内置 `/admin/` Web 控制台（拓扑总览、入网审核、设备能力对比、ACL 草稿与访问预览、审计日志）及中心托管 / 可信节点双模式。
- 提供基于 Flutter 的跨平台桌面与移动端应用（`apps/acktier`，覆盖 Windows / macOS / Linux / Android / iOS）与 OpenWrt LuCI 面板（`apps/openwrt`）。

### Phase 6：生产性能、安全性与分发增强（进行中）
- **高可用与运维加固**：推进多节点故障升级演练、独立的紧急吊销通道与 Owner 根密钥轮换方案。
- **吞吐性能**：评估无分配缓冲区（Zero-alloc buffers）、GSO/GRO 批处理与 Linux 多队列 TUN 优化，面向 1 Gbps+ 场景调优。
- **分发与生态**：完善多平台安装包、容器化镜像与跨网中继基础设施（预留网段 `10.77.254.0/23`）。

---

[← 返回中文专题文档目录](../README.md)
