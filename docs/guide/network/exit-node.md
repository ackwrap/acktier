# 出口节点（Exit Node）

出口节点（Exit Node）允许客户端将全部公网流量（IPv4 `0.0.0.0/0` 与 IPv6 `::/0`）及非虚拟网域名解析通过加密隧道转发给指定的网关节点出网，同时具备严格的防泄漏保护机制。

## 1. 配置出口网关节点

1. 在具备公网出网能力的网关节点上宣告出口：
   ```sh
   acktierd up --server https://203.0.113.10:15662 --advertise-exit-node
   ```
2. 在策略中完成两项授权并由 Owner 签名发布：
   - **路由批准**：在 `/admin/` 设备路由设置中批准该网关的 `0.0.0.0/0` 与 `::/0`（或在 `policy.json` 对应成员加入 `"routes": ["0.0.0.0/0", "::/0"]`）。
   - **ACL 放行（含出口 DNS）**：同时放行客户端到公网目标（如 `autogroup:internet`）以及到网关节点虚拟身份 **UDP 53 端口** 的权限，例如：
     - 目标 `autogroup:internet`（所需协议与端口）
     - 目标 `tag:exit:53`（UDP，用于加密出口 DNS 查询）

> [!TIP]
> **版本匹配提示**
>
> 客户端与出口网关请尽量保持相近的 AckTier 版本，以获得完整的加密出口 DNS 支持。
>
> 使用三档「出口保护」时，桌面客户端与本机 `acktierd` 需配套升级。OpenWrt 请安装同一发行版本的 `acktierd` 和 `luci-app-acktier`，后者包含 LuCI 页面、AckTier 的 rpcd 桥接脚本和 `set_exit_protection` 的 ubus 访问权限。旧版客户端仍可用 `POST /local/v1/exit-node` 切换出口；新版界面切换保护档位需要 `PATCH /local/v1/exit-node`，不会回退到旧接口。

## 2. 客户端开启与切换出口节点

如果本机已获批 `0.0.0.0/0` 或 `::/0`，就不能再选择其他全局出口。`acktierd up --exit-node <节点>` 和 `acktierd exit-node <节点>` 都会返回冲突。要切换，请先撤销本机的默认路由批准。

如果批准到达前已经选过其他出口，守护进程会清除旧选择并解除严格防回退。只有系统确认撤销旧路由后，客户端才会提示切换完成；撤销失败时可在概览或 `acktierd status` 查看待处理状态，守护进程会重试。LuCI 离线导出的保护档位取自守护进程状态文件；文件不可用时，备份会省略这两个字段。

**出口网关还可以配置 SOCKS5 上游。** 上游仅承接公网出口的 TCP、UDP 和出口 DNS；明确批准的子网仍由网关本地转发，ICMP 仍使用出口节点网卡。只配置订阅且重启时暂时取不到代理时，公网出口流量会被阻止，直到代理池恢复或管理员成功停用上游。固定模式显示的是订阅上报的 IP，不是公网实测值；按连接随机模式没有固定 IP。固定模式有其他代理可选时才能轮换。

桌面端在「概览」或「节点」中应用全局出口时，如果当前节点尚未启用系统 TUN，会请求管理员授权并沿用原入网档案启动系统 TUN 服务。取消授权时不会提交新的出口选择；桌面端在系统路由接管后才确认更新。

在客户端（需系统 TUN 模式 `-tun os` 及对应管理员/root 权限）执行：

```sh
# 公网走出口，默认保留本机直连局域网
acktierd exit-node <网关节点名>

# 重新放行先前关闭的直连局域网
acktierd exit-node --allow-lan-access=true <网关节点名>

# 在保持出口的同时关闭局域网直连
acktierd exit-node --allow-lan-access=false <网关节点名>

# 取消出口节点，恢复正常直连上网与系统 DNS
acktierd exit-node none
```

也可在 `acktierd up` 时附带 `--exit-node <网关节点名>`。不传 `--allow-lan-access` 会沿用已保存的设置。

## 3. 路由接管与防泄漏保护机制

当出口节点启用时，AckTier 采取**「故障闭环（Fail-Closed）」**策略防止流量意外明文泄漏：
- 如果所选出口仅批准了 IPv4 而未批准 IPv6（或反之），未获批准的地址族流量会被保留阻断而不会泄漏到物理网卡。
- 如果出口节点临时失联，客户端**不会**自动撤回全局捕获路由，而是在 `acktierd status` 中报错提示；你可以切换至其他可用出口，或执行 `acktierd exit-node none` / `acktierd down` 恢复正常网络。

### 各平台 DNS 与流量防泄漏实现细节

- **Linux**：
  - 出口解析器同时接管 `systemd-resolved` 绑定到物理网卡的域查询；即使开启 `--allow-lan-access`，物理网卡上的 53（DNS）和 853（DoT）出站端口仍会被阻断（仅允许 `acktierd` 自身底层 socket 用于初始化解析中心域名）。
  - 若系统存在优先级高于出口捕获的策略路由规则，会在 `status` 中提示策略路由冲突。
  - 守护进程会持久化备份原始 `/etc/resolv.conf`，重启或 `down` 时自动还原。
- **Windows**：
  - 为 Wintun 配置 MagicDNS 并安装默认 NRPT 规则。
  - 通过动态 **Windows Filtering Platform (WFP)** 流量守卫阻断 Wintun、环回、AckTier 底层连接、必要 DHCP/IPv6 邻居发现及显式允许的本地局域网之外的全部流量，同时独立阻断物理网卡 53/853 DNS/DoT 泄漏（即使进程异常退出，内核也会自动清理动态 WFP 过滤器）。
  - *注意*：Windows Sandbox 默认设置了 `SendDnsToHost=1` 会绕过客户端 NRPT/Wintun 直接通过 Hyper-V RPC 请求宿主机 DNS。
- **macOS**：
  - 修改各网络服务的 DNS 前会持久化保存原配置，并在随后接入的新网络服务上同步应用出口 DNS；即便进程异常终止，下次不带出口启动系统 TUN 时也会自动恢复原 DNS。

---

[← 返回中文专题文档目录](../../README.md)
