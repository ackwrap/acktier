# 命令行参数与配置参考

本页汇总 `acktier-server` 与 `acktierd` 的全部命令行参数、子命令及常用环境变量。

## 1. 中心服务器参数（`acktier-server`）

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `-listen` | `127.0.0.1:8080` | 节点控制面与中心中继监听地址（非回环地址须配合 TLS） |
| `-admin-listen` | `127.0.0.1:8081` | Web 管理台与管理 API 独立监听地址（空串禁用；非回环强制 TLS） |
| `-public-host` | `127.0.0.1` | 向客户端通告的中心公网域名或 IP（用于中继与 STUN） |
| `-stun` | `0.0.0.0:3478` | 主 UDP STUN 监听地址（空串禁用，可复用控制端口如 `:15662`） |
| `-stun-alt` | `0.0.0.0:3479` | 备 UDP STUN 监听地址（用于 NAT 类型探测，可复用如 `:15663`） |
| `-stun-alt-public-host` | `""` | 当备 STUN 位于第二公网 IPv4 时显式指定该公网 IP |
| `-disable-relay-data` | `false` | 禁用中心数据面中继（仅保留信令、STUN 与打洞协调） |
| `-data` | `./data/center/server.sqlite` | SQLite 持久化路径（传入空 `-data=` 为纯内存测试模式） |
| `-center-node` | `true` | 持久化中心使用系统 TUN 自动加入新网络，取地址池的首个可用 IPv4；空 `-data=` 时不启用 |
| `-credentials-file` | `""` | 写入初始随机管理员密码的私密文件（`0600`） |
| `-admin-password-file` | `""` | 从只读私有文件读取指定管理员密码（优先于 `ACKTIER_ADMIN_PASSWORD`） |
| `-reset-admin-password` | `false` | 启动时重置管理员密码并使历史会话失效 |
| `-managed-owner` | `false` | 跳过 Web 向导，直接非交互式初始化默认**中心托管签名模式** |
| `-managed-signer` | `<data同级>/managed-signer.json` | 中心托管模式 Ed25519 签名密钥文件路径 |
| `-delegate-controller` | `""` | 可选 `controller-trust.json`，启用受控 API 委托 |
| `-tls-cert` / `-tls-key` | `""` | 外部 TLS 证书链与私钥 PEM 文件（支持 15s 自动热重载与 `SIGHUP`） |
| `-acme-hosts` | `""` | 启用内置 ACME 的逗号分隔域名或公网 IPv4/IPv6（IP 自动用 `shortlived`） |
| `-acme-email` | `""` | ACME 账号联系邮箱 |
| `-acme-http` | `""` | ACME `HTTP-01` 验证监听地址（如 `:80`） |
| `-acme-tls-alpn` | `""` | 专用 `TLS-ALPN-01` 监听地址（如 `:443`） |
| `-acme-profile` | 自动 | 覆盖 ACME 证书 Profile |
| `-acme-staging` | `false` | 使用 Let's Encrypt Staging 测试环境 |
| `-acme-directory` | Let's Encrypt Prod | 自定义 RFC 8555 ACME 目录 URL |
| `-acme-cache-dir` | `<data同级>/acme` | ACME 账号密钥与证书缓存目录 |
| `-insecure-http` | `false` | 允许非回环节点监听使用明文 HTTP（仅限实验，绝不开启明文远程后台） |
| `-print-credentials` | `false` | 在本地调试时向 stdout 打印引导凭证（绝不打印管理员密码） |

- **离线子命令**：`acktier-server reset-password -data <sqlite路径>`（须在停止中心服务后执行）。

## 2. 节点守护进程参数（`acktierd [daemon] [flags]`）

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `-state` | `./data/acktierd-state.json` | 节点持久化状态与密钥路径 |
| `-hostname` | `""` | 可选的节点主机名 |
| `-require-joined` | `false` | 要求节点已完成并持久化入网审批才允许启动 |
| `-server` | `""` | 中心节点控制 URL，配置后守护进程启动即自动入网重连 |
| `-auth-key` | `""` | 无人值守初次入网使用的 `PreAuthKey` |
| `-tls-ca` | `$ACKTIER_TLS_CA` | 验证中心 TLS 的私有根 CA PEM 文件路径 |
| `-insecure-http` | `false` | 允许非回环连接明文 HTTP 中心（仅限测试） |
| `-control-lease-ttl` | `4h` | 控制流断连后保留最近一次已验证策略的最长租约（最小 `1m`） |
| `-tun` | `auto` | TUN 模式：`auto`（优先系统 TUN，失败回退内存）\| `os` \| `memory` |
| `-ifname` | `acktier` | Linux/Windows 系统虚拟网卡名（macOS 自动分配 `utunN`） |
| `-mtu` | `1380`（默认 `tun.DefaultMTU`） | 隧道内部 MTU（范围 `1280`–`65535`） |
| `-exit-forwarding` | `auto` | 网关转发模式：`auto` \| `userspace` \| `kernel` |
| `-udp` / `-tcp` / `-hy2` / `-anytls` | `0.0.0.0:0` | 四种数据面传输监听地址（设为空字符串如 `-tcp=` 可关闭） |
| `-public-stun` | `true` | 中心未提供 STUN 或连续三轮探测失败时，可使用公共 STUN 发现 UDP 映射。设为 `false` 可关闭公共后备池。 |
| `-stun-servers` | `""` | 自定义公共后备池（逗号分隔的 `主机:端口`）。默认池优先在斗鱼、B 站、小米、芒果 TV 中轮选两个不同提供商；健康地址不足时用海外地址补位。回环控制地址默认不使用公共池，显式指定地址除外。 |
| `-upnp` | `true` | 启用 UPnP IGD 与 NAT-PMP 自动端口映射 |
| `-lan-discovery` | `true` | 启用 L2 局域网节点发现广播（UDP `41921`） |
| `-relay-mode` | `auto` | Peer Mesh 跳板模式：`auto` \| `on` \| `off` |
| `-relay-max-mbps` | `0` | 充当跳板时的转发限速（Mbps，`0` 为不限） |
| `-can-relay` | `false` | 强制开启跳板中继（`-relay-mode=on` 的别名） |
| `-api` | `127.0.0.1:41920` | 回环 LocalAPI 监听地址（空串禁用 TCP 端口） |
| `-ipc` | `auto` | 内核 IPC 端点：`auto` \| `off` \| `pipe://...` \| `unix://...` |
| `-insecure-remote-api` | `false` | 允许非回环绑定 LocalAPI（极不安全，仅限调试） |

## 3. `acktierd` 常用子命令速查

| 子命令 | 用途 |
| --- | --- |
| `acktierd up --server <URL> [flags]` | 连接中心或提交入网申请（支持 `--auth-key`、`--hostname`、`--advertise-routes`、`--advertise-exit-node`、`--exit-node`、`--allow-lan-access`、`--relay-mode`） |
| `acktierd down` | 断开组网连接并恢复系统路由与 DNS |
| `acktierd status [--json]` | 查看本机虚拟 IP、NAT 类型、签名版本、NetMap 控制连接、对端路径、延迟与流量 |
| `acktierd ping <节点名或IP> [-c <次数>]` | 端到端数据面延迟探测并显示所走路径（直连/跳板/中继） |
| `acktierd icmp-simulation [off \| on <最小毫秒> <最大毫秒>]` | 查看、关闭或设置本机经出口访问公网 IP 时的系统 Ping 模拟。范围为 1～60000 毫秒，组网 IP、子网 IP 和 AckTier 保留真实延迟 |
| `acktierd mesh [--json]` | 查看多跳 Peer Mesh 路由与链路成本 |
| `acktierd peer-relay <目标节点> <中继节点\|auto>` | 为本机到目标指定第一跳中继，后续跳自动选路；指定线路不可用时不回退 |
| `acktierd netcheck [--json]` | 实时检测 STUN 公网映射地址与 NAT 类型 |
| `acktierd dns <主机名>` | 测试 MagicDNS 解析结果 |
| `acktierd exit-node [--allow-lan-access] <节点名\|none>` | 切换或取消全局出口节点 |
| `acktierd service install\|uninstall\|start\|stop\|restart\|status` | 跨平台系统服务安装与启停管理 |
| `acktierd node-key [--state <路径>]` | 打印本机节点公钥，用于入网前人工核验 |
| `acktierd trusted-node <子命令>` | 可信节点模式全套管理（`pair`、`join-local`、`requests`、`nodes`、`prepare-member`、`apply`、`renew`、`watch`、`key-create`、`key-list`、`key-revoke`）；`watch` 常驻并提前自动续签 |
| `acktierd join` / `key` / `route` / `acl` | 离线入网及委托控制面管理命令 |

`acktierd status --json` 的 `controlMapPath` 取自节点实际使用的 NetMap 长连接：`direct` 表示直连中心；`relay` 搭配 `controlViaRelay` 给出中继节点名；`disconnected` 表示当前没有已确认的 NetMap 连接。字段缺失表示未报告。中心节点详情显示最近一次心跳上报的观测值；心跳本身能够直连、或中心中继 RTT 较低，都不能证明 NetMap 已恢复直连。

## 4. 环境变量

- `ACKTIER_API`：指定 CLI 访问的 LocalAPI 地址（默认 `http://127.0.0.1:41920`），同机多实例调试时非常实用。
- `ACKTIER_TLS_CA`：默认私有 CA 证书路径（相当于传入 `-tls-ca`）。
- `ACKTIER_ADMIN_PASSWORD`：未指定 `-admin-password-file` 时供中心初始化使用的管理员密码环境变量。

---

[← 返回中文专题文档目录](../../README.md)
