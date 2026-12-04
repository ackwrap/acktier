# 完整节点与控制 API（`pkg/client`）

`github.com/ackwrap/acktier/pkg/client` 为需要嵌入完整节点引擎（支持系统 TUN、自定义 `PacketDevice` 或内存模式）、控制本机 `acktierd` 或编程式管理中心的 Go 项目提供三套客户端 API。

## 1. 嵌入完整节点引擎（`client.NewNode`）

适合桌面/移动端壳程序或深度集成组件，支持状态事件订阅、自定义 TUN 后端与网络漫游通知：

```go
cfg := client.DefaultNodeConfig("./data/my-client.json")
cfg.Hostname = "my-workstation"
cfg.TUNMode = client.TUNAuto // 依次尝试 Wintun / TUN / utun，必要时回退 memory
cfg.OwnerTrustFile = "./trust.json"
cfg.RequireOwner = true

node, err := client.NewNode(cfg)
if err != nil {
	log.Fatal(err)
}
defer node.Close()

// 订阅连接状态与虚拟 IP 变更事件
unsub := node.Subscribe(func(ev client.Event) {
	log.Printf("Event=%s State=%s IP=%s", ev.Type, ev.Status.State, ev.Status.IPv4)
})
defer unsub()

nm, err := node.Up(ctx, client.UpOptions{
	ServerURL: "https://203.0.113.10:15662",
	AuthKey:   "ackkey-...",
	CanRelay:  true,
})
```

### 关键运行时特性

- 当节点状态文件固定 Owner 公钥后，`OwnerTrustFile` 在后续重启时可省略，所有权验签仍会强制生效。
- 若中心临时不可达，默认最多保留最后一次已验签授权 **4 小时**（`ControlLeaseTTL`，最低 `1m`，且受签名自身到期时间限制）。
- 收到操作系统网卡变更事件时，调用 `node.NotifyNetworkChange()`（或 `DaemonClient` 同名接口）即可立即触发 STUN 重测与对端漫游探测。

## 2. 控制本机 `acktierd` 守护进程（`client.DaemonClient`）

通过本机回环 LocalAPI（自动读取受保护的 Bearer Token）查询节点状态、多跳路由表、STUN 结果或发起端到端探测：

```go
dc := client.NewDaemonClient(client.DefaultLocalAPIURL, nil)
status, _ := dc.Status(ctx)
meshRoutes, _ := dc.Mesh(ctx)
netReport, _ := dc.NetCheck(ctx)
pingRes, _ := dc.Ping(ctx, "order-service", 3*time.Second)
```

## 3. 中心管理控制客户端（`client.AdminClient`）

用于自动化创建入网密钥、拉取待审核请求列表以及发布 Owner 签发后的授权快照：

```go
admin := client.NewAdminClient("https://127.0.0.1:15663", "adm_token", nil)
key, _ := admin.CreatePreAuthKey(ctx, client.CreateKeyOptions{
	Label:    "ci-worker",
	Reusable: true,
})
requests, _ := admin.OwnerJoinRequests(ctx) // 签名前务必独立核对设备公钥

// env 为 Owner 签名生成的 types.OwnerAuthorization
version, err := admin.PublishOwnerAuthorization(ctx, env)
```

---

[← 返回中文专题文档目录](../../README.md)
