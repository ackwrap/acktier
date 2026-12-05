# ACL 访问控制

AckTier 在每个节点的数据面上运行由 Owner 签名的有状态包过滤器。显式 ACL 按首条匹配生效。未匹配的流量中，仅默认放行已签发成员的组网 IPv4 地址之间的 ICMP，以及组网 IPv6 地址之间的 ICMPv6。无需添加 ACL 条目，已宣告子网、出口目标及其他未匹配流量仍需显式授权。

## 核心规则与选择器

在 `acl.acls` 数组中，每条规则可指定 `action`（`accept` / `drop`）、`proto`（如 `tcp`、`udp`、`icmp`、`gre` 或留空匹配全部）以及 `src`（源选择器）与 `dst`（目标端口选择器，如 `node:2:443`）。

支持的选择器语法如下：

| 选择器 | 示例 | 含义与信任前提 |
| --- | --- | --- |
| `node:<id>` | `node:1`, `node:2:443` | 匹配签名成员列表中的指定节点 ID（信任选择器需已授权成员） |
| `nodekey:<key>` | `nodekey:xk-...` | 按节点 X25519 公钥匹配 |
| `tag:<name>` | `tag:server`, `tag:exit:53` | 匹配在签名策略中被授予该标签的设备 |
| `group:<name>` | `group:ops` | 匹配策略 `groups` 中定义的用户/成员组 |
| `hosts` 别名 | `nas-db:5432` | 匹配策略 `hosts` 映射表中的自定义主机别名 |
| IP / CIDR | `192.168.10.0/24:80` | 匹配指定的 IPv4/IPv6 地址或子网网段 |
| `autogroup:overlay` | `autogroup:overlay:443` | 匹配签名策略的 IPv4 和 IPv6 组网地址池，可用于源和目标；不会放行池外的子网或出口目标 |
| `autogroup:internet` | `autogroup:internet:443` | 匹配公网互联网目标（**自动排除**虚拟网段、RFC 1918 私网、已批准子网以及文档/基准测试网段） |

> [!WARNING]
> **测试/保留 IP 网段提示**
>
> `autogroup:internet` 会自动排除文档与基准测试网段（例如 `198.18.0.0/15`）。如果在实验环境中需要访问这类测试地址，请在 ACL 中写入显式的 IP 与端口规则（如 `198.18.0.10:443`）。

## 完整 `policy.json` 示例

无论是从 `/admin/` 导入导出，还是在可信节点编辑 `./data/trusted-node/policy.json`，策略文件结构如下：

```json
{
  "overlay": {
    "ipv4Pool": "10.77.77.0/24",
    "ipv6Pool": "fd4a:9d2e:7c81:77::/64",
    "ipv4LastSubnet": "10.77.253.0"
  },
  "members": [
    {
      "id": 1,
      "name": "laptop",
      "nodeKey": "<LAPTOP_PUBLIC_KEY>",
      "ipv4": "10.77.77.1",
      "ipv6": "fd4a:9d2e:7c81:77::1",
      "tags": ["tag:client"]
    },
    {
      "id": 2,
      "name": "nas",
      "nodeKey": "<NAS_PUBLIC_KEY>",
      "ipv4": "10.77.77.2",
      "ipv6": "fd4a:9d2e:7c81:77::2",
      "tags": ["tag:server"],
      "routes": ["192.168.10.0/24"]
    }
  ],
  "acl": {
    "acls": [
      {
        "action": "accept",
        "proto": "tcp",
        "src": ["node:1"],
        "dst": ["node:2:443", "192.168.10.0/24:80,443"]
      },
      {
        "action": "accept",
        "proto": "icmp",
        "src": ["tag:client"],
        "dst": ["tag:server"]
      }
    ]
  },
  "dns": {
    "enableMagicDNS": true,
    "magicDNSSuffix": "ack.internal"
  }
}
```

## 访问预览（Access Preview）

在中心 `/admin/` → **访问控制 → 访问预览** 中，无需发送真实网络流量，即可直接输入源节点/IP、目标成员/IP/端口与协议，实时对比「**当前已发布策略**」与「**草稿策略**」的放行/拒绝结论及命中的具体规则序号。

## 安全过滤与策略生效机制

- **IPv6 与分片防护**：内置过滤器会严格校验 IPv6 扩展头部，并默认丢弃 IP 分片与未知扩展头，防止过滤绕过。
- **状态重置边界**：当发布**新策略变更**（成员/ACL/路由修改）或节点执行 `acktierd down` 时，会清空旧的连接追踪与已有策略会话；若仅是对连续版本进行**纯续期（Renew）**，已建立的会话会继续保持。
- **草稿不影响数据面**：在中心编辑并保存草稿不会影响线上流量，只有经 Owner 签名并发布后节点才会核验并应用新策略。

---

[← 返回中文专题文档目录](../../README.md)
