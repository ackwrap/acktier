# 魔法 DNS（MagicDNS）

AckTier 内置了随策略签名分发的 MagicDNS 解析器，让你无需记忆虚拟 IP 即可通过易记的主机名互访（例如 `nas.ack.internal`）。

## 工作原理

- **保留地址**：每个网络在分配的虚拟 IPv4 与 IPv6 地址池中，固定将 **`.53`**（默认 `10.77.77.53`）与 **`::53`** 保留给本地 MagicDNS 服务。
- **微秒级本地响应**：当客户端查询后缀匹配的域名、反向 PTR 记录或向 `.53` 发送 ICMP 探测时，本地虚拟网卡适配器直接拦截响应（延迟通常低于 **0.1 ms**），不走中心服务器。
- **默认域名后缀**：默认后缀为 `ack.internal`（可通过策略修改）。成员注册名称为 `nas` 时，自动对应 `nas.ack.internal`。

## 启用与配置 MagicDNS

### 在 Web 控制台配置（中心托管模式）

1. 登录 `/admin/` → **DNS** 页面。
2. 开启 **启用 MagicDNS**，按需自定义 **MagicDNS 后缀**（如 `ack.internal`）、上游 DNS 服务器以及签名 STUN 地址。
3. 保存草稿并经 Owner 签名发布即可生效。

### 在 `policy.json` 中配置（可信节点模式或手动导入）

```json
{
  "dns": {
    "enableMagicDNS": true,
    "magicDNSSuffix": "ack.internal"
  }
}
```

## 诊断解析结果

在已接入网络的节点上，使用内置命令直接验证 MagicDNS 是否返回预期的虚拟 IPv4/IPv6 地址：

```sh
acktierd dns nas
acktierd dns nas.ack.internal
```

> [!NOTE]
> **出口节点模式下的 DNS 行为**
>
> 当客户端启用了 [出口节点（Exit Node）](./exit-node.md) 时，MagicDNS 仍会在本地直接应答虚拟网络内的域名，而将所有公网域名查询安全地通过加密隧道转发给选定的出口网关（须在 ACL 中放行出口节点的 UDP 53 端口）。

---

[← 返回中文专题文档目录](../../README.md)
