# 无特权内嵌网络（`pkg/acknet`）

`github.com/ackwrap/acktier/pkg/acknet` 在定位上类似于 Tailscale 的 `tsnet`，允许 Go 应用程序直接在**纯用户态（Userspace）**接入 AckTier 虚拟网络：
- **零系统特权**：不需要创建系统 TUN 网卡，不需要 Wintun 驱动，不需要修改宿主机路由表，也无需管理员或 root 权限。
- **完整虚拟能力**：内嵌节点同样拥有独立的虚拟 IP（如 `10.77.77.2`）、端到端加密、四协议传输（UDP/TCP/HY2/AnyTLS）、多跳中继以及 MagicDNS 解析。

## 1. 在服务进程中监听虚拟网络请求（`Listen`）

通过 `srv.Listen("tcp", ":8080")` 可直接返回一个标准的 Go `net.Listener`，无缝对接 `net/http`、gRPC 或任意自定义 TCP/UDP 服务：

```go
package main

import (
	"fmt"
	"log"
	"net/http"

	"github.com/ackwrap/acktier/pkg/acknet"
)

func main() {
	srv := &acknet.Server{
		Hostname:       "order-service",
		ControlURL:     "https://203.0.113.10:15662",
		AuthKey:        "ackkey-your-preauth-key",
		StateDir:       "./data/order-service",
		OwnerTrustFile: "./trust.json",
		RequireOwner:   true,
	}
	defer srv.Close()

	// 在 AckTier 虚拟地址上创建标准 net.Listener
	ln, err := srv.Listen("tcp", ":8080")
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/hello", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "Hello from AckTier MagicDNS node! Remote=%s\n", r.RemoteAddr)
	})

	log.Fatal(http.Serve(ln, mux))
}
```

## 2. 主动访问对端、路由子网或暴露 SOCKS5

应用进程既可以直接使用 `HTTPClient()` 访问 MagicDNS 域名，也可以用 `Dial` 连接远端数据库/SSH，或者通过 `ListenSOCKS5` 为其他非 Go 进程提供本地代理：

```go
cliNode := &acknet.Server{
	Hostname:       "api-caller",
	ControlURL:     "https://203.0.113.10:15662",
	AuthKey:        "ackkey-your-preauth-key",
	StateDir:       "./data/api-caller",
	OwnerTrustFile: "./trust.json",
	RequireOwner:   true,
}
defer cliNode.Close()

// 1. 通过内置 HTTPClient 访问对端 MagicDNS 域名
resp, err := cliNode.HTTPClient().Get("http://order-service.ack.internal:8080/hello")

// 2. 通过标准 Dial 连接对端代理的内网子网数据库
conn, err := cliNode.Dial(ctx, "tcp", "192.168.50.10:5432")

// 3. 暴露本地 SOCKS5 代理供浏览器或外部 CLI 工具使用
socksLn, err := cliNode.ListenSOCKS5("127.0.0.1:1080")
```

> [!TIP]
> **入网与密钥持久化提示**
>
> 首次使用 `acknet.Server` 接入网络时，同样需要保持 `StateDir` 持久化并由 Owner 审核签发后才会分配虚拟地址与对端公钥；审批完成后再次启动会自动复用已保存的凭据。

---

[← 返回中文专题文档目录](../../README.md)
