# 无 TUN 模式（免 Root 权限）

在无管理员/root 权限的容器、受限终端、CI 构建环境或仅需为单个应用提供组网能力的场景中，无需创建操作系统虚拟网卡（TUN），可以通过以下两种方式运行 AckTier。

## 方式一：内存 TUN 模式（`acktierd -tun memory`）

通过指定 `-tun memory`，`acktierd` 不会申请系统 TUN 驱动、不会修改系统路由表或 DNS，即可完成完整入网、密钥交换、多协议打洞与节点间连通性测试：

```sh
acktierd -tun memory -upnp=false -lan-discovery=false \
  -state ./data/node.json \
  -owner-trust ./trust.json
```

配合 `acktierd up` 入网后，可以使用 `acktierd ping <对端名或虚拟IP>`、`acktierd status` 和 `acktierd mesh` 验证端到端隧道与策略规则。

> [!TIP]
> **同机多实例测试注意**
>
> 如果在同一台机器上同时启动多个无 TUN 守护进程，请为每个进程指定独立的 `-state` 文件与回环 `-api` 端口（例如 `127.0.0.1:41921`），并通过 `ACKTIER_API` 环境变量向对应实例下发 CLI 命令。

## 方式二：嵌入 userspace 网络与本地 SOCKS5 代理（`pkg/acknet`）

如果你需要让本机浏览器、数据库客户端、`curl` 或业务程序在**完全没有 TUN 权限**的情况下直接访问虚拟网段（`10.77.x.x`）、MagicDNS 域名（`*.ack.internal`）以及对端代理的内网子网，可以使用 `pkg/acknet` 在普通用户进程内拉起一个纯用户态网络节点，并暴露本地 `SOCKS5` 代理或直接调用 `Dial` / `HTTPClient`：

```go
package main

import (
	"log"
	"github.com/ackwrap/acktier/pkg/acknet"
)

func main() {
	srv := &acknet.Server{
		Hostname:       "dev-socks",
		ControlURL:     "https://203.0.113.10:15662",
		AuthKey:        "ackkey-your-preauth-key",
		StateDir:       "./data/dev-socks",
		OwnerTrustFile: "./trust.json",
		RequireOwner:   true,
	}
	defer srv.Close()

	// 在本地环回端口暴露 SOCKS5 代理，无需任何管理员权限
	ln, err := srv.ListenSOCKS5("127.0.0.1:1080")
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("SOCKS5 listening on %s", ln.Addr())
	select {}
}
```

启动后，在任意支持代理的工具中指定 `socks5h://127.0.0.1:1080`（使用 `socks5h` 让远端节点解析 `*.ack.internal` MagicDNS 域名）：

```sh
curl --proxy socks5h://127.0.0.1:1080 http://order-service.ack.internal:8080/hello
```

更多无特权嵌入式用法请参阅 [无特权内嵌网络（pkg/acknet）](../sdk/acknet.md)。

---

[← 返回中文专题文档目录](../../README.md)
