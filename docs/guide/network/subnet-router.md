# 子网代理（点对网 / 网对网）

通过子网路由功能，一台部署在内网的 AckTier 节点可以将它所在物理局域网的 CIDR 网段（例如家里的 `192.168.10.0/24` 或云 VPC `172.20.0.0/16`）安全地暴露给虚拟组网中的其他节点访问；若两端各自宣告不同内网网段，即可构成**网对网（Site-to-Site）**互联。

## 1. 在网关节点宣告内网子网

在需要充当子网网关的设备上执行：

```sh
acktierd up --server https://203.0.113.10:15662 --advertise-routes 192.168.10.0/24
```

如需同时宣告多个网段，用英文逗号分隔，例如 `--advertise-routes 192.168.10.0/24,10.20.0.0/16`。

> [!WARNING]
> **网段冲突限制**
>
> 被宣告的内网子网**不能**与 AckTier 自身的虚拟地址池（默认 `10.77.x.x`）重叠。

## 2. 在策略中批准子网与配置 ACL

子网宣告不会自动生效，必须由 Owner 签名批准：

1. 在中心管理台 `/admin/` 打开 **设备 → 目标设备详情 → 编辑路由设置**（或设备表行末 `⋯ → 编辑路由设置`），勾选批准该设备宣告的 `192.168.10.0/24`。
   - 若直接编辑 `policy.json`，则在对应成员的 `"routes"` 字段中加入 `["192.168.10.0/24"]`。
2. 在 **访问控制（Access controls）** 中添加允许访问目标内网 IP 与端口的规则（例如允许 `node:1` 访问 `192.168.10.0/24` 的 TCP `80,443,22`）。
3. 签名并发布新策略。发布后，有权限的对端节点会自动安装前往 `192.168.10.0/24` 的路由。

## 3. 转发模式与安全性说明

AckTier 默认启用 `-exit-forwarding=auto`，根据宿主环境自动选择最佳转发引擎：
- **Linux 系统 TUN 自动内核模式**：当系统具备 `ip`、`nft`、`/dev/net/tun` 和 `CAP_NET_ADMIN`，且未检测到可能拦截转发包的严格宿主防火墙（如 Docker `FORWARD DROP` 或 `firewalld`）时，优先启用内核原生转发 + `nftables` NAT。
- **userspace gVisor 网关模式**：在其他平台（Windows / macOS）或检测到防火墙限制时，自动无缝切换至内置的 **gVisor userspace L3→L4 NAT 网关**（支持 TCP、UDP 与 ICMP），无需在宿主机手动配置 `sysctl ip_forward` 或 `iptables` SNAT。

可在网关运行 `acktierd status` 查看当前生效的 `gatewayForwarding` 模式，或显式通过 `-exit-forwarding=kernel` / `-exit-forwarding=userspace` 强制指定：
- **内置安全隔离**：userspace 子网网关会自动拦截针对网关宿主机环回地址（`127.0.0.0/8`、`::1`）、云厂商元数据地址（IMDS `169.254.169.254`）以及本机管理端点的探测访问。
- **Linux 内核模式补充**：使用 `-exit-forwarding=kernel` 时还支持通过 `"proto": "gre"` 在 ACL 中放行 GRE 流量，但需确保宿主机现有防火墙允许对应转发链。

---

[← 返回中文专题文档目录](../../README.md)
