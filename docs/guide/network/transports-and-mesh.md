# 多协议直连与 Peer Mesh

AckTier 内置了 4 种对等传输协议，并结合有界 Dijkstra 多跳路由与 UDP 黑洞快速检测，在复杂、受限或高丢包网络下持续维持最优链路。

## 1. 四种内置传输协议

`acktierd` 默认同时监听并探测以下 4 种直接传输协议（均直接承载 AckTier 加密数据帧）：

| 协议 | 对应参数 | 底层传输 | 适用网络环境 | 协议惩罚分 |
| --- | --- | --- | --- | --- |
| **Native UDP** | `-udp` | 原生 UDP | 宽带直连、局域网，开销最低 | `+0 ms` |
| **Hysteria 2 (`hy2`)** | `-hy2` | QUIC / UDP | 存在 UDP 轻度限速或抖动的公网链路 | `+1 ms` |
| **Multiplexed TCP** | `-tcp` | 全双工复用 TCP | UDP 被防火墙完全屏蔽、或对称 NAT 仅能由一方入站连接（支持反向复用） | `+3 ms` |
| **AnyTLS (`anytls`)** | `-anytls` | TLS / TCP（带填充） | 对纯 TCP/UDP 有深度特征干扰的环境，单条 TLS 会话双向复用 | `+5 ms` |

- **按需禁用特定协议**：只需将对应参数设为空字符串，例如仅保留 TCP 与 AnyTLS 时可传 `-udp= -hy2=`。
- **公网节点 / 跳板机固定双端口配置**：在拥有公网 IP 的节点上，可将 UDP 与 TCP 分别复用到 2 个高位端口（例如 `15664` 与 `15665`）并开启强制跳板中继：

```sh
acktierd -tun os -relay-mode on \
  -udp :15664 -tcp :15664 \
  -hy2 :15665 -anytls :15665 \
  -state /var/lib/acktier/node/state.json \
  -owner-trust /var/lib/acktier/node/owner-trust.json \
  -server https://203.0.113.10:15662
```

*(云防火墙只需放行 `15664` TCP+UDP 与 `15665` TCP+UDP 即可。)*

## 2. 链路评分与智能切换（`Selector.Score`）

引擎每 **15 秒** 对在线对端的所有候选传输进行一次认证探测，使用指数加权移动平均平滑延迟（`EWMA = 0.75 * 历史RTT + 0.25 * 本次RTT`），按如下公式计算综合评分（**分值越低越优先**）：

$$\text{Score} = \text{SmoothedRTT (ms)} + \text{ProtocolPenalty} + \text{LANBonus}$$

- 同局域网或内网直连候选享有 **-4 ms** 加成（`LANBonus`）。
- 当某条直连传输劣化时，选择器会无缝切换至得分更优的另一条存活路径，**上层建立的 TCP/SSH/HTTP 连接不会断开**。

## 3. 多跳 Peer Mesh 中继选路

当两台设备无法直接打通、或直连公网绕远丢包严重时，AckTier 允许具备公网或优质互联条件的节点作为**密文转发跳板**：

### 控制参数

- `-relay-mode auto`（默认）：节点根据公网网卡、STUN `open-public` 结果或 UPnP 映射情况自动判断是否开放跳板资格（普通内网节点自动跳过）。
- `-relay-mode on`（或 `-can-relay`）：强制允许为同网络其他节点转发密文。
- `-relay-mode off`：禁止充当跳板节点。
- `-relay-max-mbps <数值>`：限制充当中继跳板时的转发带宽上限（Mbps，`0` 为不限速）。

### 丢包与抖动感知成本计算

节点基于最近 **32 次** 探测计算丢包率（`Loss`）与 RFC 3550 抖动（`Jitter`），链路成本公式为：

$$\text{Cost} = \text{RTT} + 2 \times \text{Jitter} + 300\text{ms} \times \text{Loss}$$

- `mesh.Router` 使用**最多 4 跳**的有界 Dijkstra 算法计算无环最短路径（每增加一跳附加 `1.5 ms` 转发惩罚）。
- **劣化直连自动绕行**：当存在可用的 Peer Mesh 路径，且直连延迟比多跳路径总成本高出 **10 ms** 以上时（例如直连 180 ms 丢包链路 vs 经过本地 CN2 跳板的 25 ms 路径），流量会自动借道跳板。
- **与中心中继公平比较**：中心中继带有 `6 ms` 的惩罚权重以优先保护中心带宽；仅当中心中继明显更优（例如 15 ms 中心中继 vs 180 ms 对端路径）或无可用 Peer 路径时才会使用中心转发。

## 4. 快速 UDP 黑洞检测

在持续发送出向流量但没有收到对端认证回包时，引擎会触发黑洞保护机制（空闲时不产生额外探测流量）：
1. **2.5 秒** 无认证回包：立即发送快速探测，排除单向 UDP 丢包误判。
2. **4.5 秒** 仍无响应：标记该直连路径不可用，后续数据包立即切换至最优跳板或中心中继；待原路径恢复后可重新参与选路。

---

[← 返回中文专题文档目录](../../README.md)
