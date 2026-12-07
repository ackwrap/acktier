# AckTier 反向代理部署指南（Lucky / 1Panel / 宝塔 / Caddy / Nginx）

> English version: [Reverse Proxy Deployment Guide (English)](REVERSE_PROXY.md) | 返回主文档：[完整使用与部署指南（中文）](USER_GUIDE_ZH.md) | [Docker 与 JSON 配置指南](DOCKER_AND_CONFIG_ZH.md)

本文介绍如何复用现有的反向代理或服务器面板托管域名 TLS 证书，在标准 `443` 端口反代 `acktier-server`（节点控制面、WebSocket `/relay` 中继与 `/admin/` 管理后台）。

---

## 1. 选型原则：纯公网 IP vs 域名反向代理

- **纯公网 IP 部署（无域名）**：**无需**额外部署反向代理。`acktier-server` 内置 ACME 客户端，可直接自动申请并续期 Let's Encrypt `shortlived` 公网 IP 证书：
  ```sh
  acktier-server \
    -listen :15662 \
    -admin-listen 127.0.0.1:15663 \
    -public-host <PUBLIC_IP> \
    -acme-hosts <PUBLIC_IP> \
    -acme-tls-alpn 0.0.0.0:443 \
    -stun :15662 \
    -stun-alt :15663 \
    -data /opt/acktier/data/server.sqlite
  ```
  详见 [TLS 与内置 ACME 专题文档](TLS_AND_ACME.md)，或直接使用 JSONC 配置模板 [`deploy/config/server-acme-ip.example.json`](../deploy/config/server-acme-ip.example.json)（`acktier-server -config server.json`）。
- **域名部署**：推荐直接让你服务器上现有的反向代理工具（**Lucky**、**1Panel / 宝塔面板**、**Caddy**、**Nginx Proxy Manager (NPM)**、**原生 Nginx**、**Traefik**、**Apache**、**Cloudflare Tunnel**）在 `:443` 统一管理域名 TLS 证书，再通过本机回环（`127.0.0.1`）或 Docker 内网将 HTTP 流量转发给 `acktier-server`。这样既可以与服务器上其他网站复用 `443` 端口，也无需跨进程共享证书文件权限，客户端连接时更无需指定端口号或 `-tls-ca`。现成反代与服务端配置模板位于 [`deploy/reverse-proxy/`](../deploy/reverse-proxy/README.md) 与 [`deploy/config/server.example.json`](../deploy/config/server.example.json)。

---

## 2. `acktier-server` 后端启动模式

以下示例假设外部访问域名为 `https://vpn.example.com`，VPS 真实公网 IP 为 `203.0.113.10`。

### 2.1 模式一：单后端端口合一模式（最简推荐）

**适用场景**：使用 Lucky、1Panel、宝塔面板、NPM 或 Caddy，希望只配**一条**反代规则即可同时承载节点控制流（`/api/v1/*`）、WebSocket 中继（`/relay`）与 Web 管理台（`https://vpn.example.com/admin/`）。

```sh
acktier-server \
  -listen 127.0.0.1:15662 \
  -admin-listen same \
  -trusted-proxies loopback \
  -public-url https://vpn.example.com \
  -stun-public-host 203.0.113.10 \
  -stun 0.0.0.0:3478 \
  -stun-alt 0.0.0.0:3479 \
  -data /opt/acktier/data/server.sqlite
```

核心参数说明：
- `-admin-listen same`：将 `/admin/` 管理台合并挂载到 `-listen` 同一个监听端口，所有功能共用单一后端目标 `http://127.0.0.1:15662`。
- `-trusted-proxies loopback`：仅信任来自本机回环（`127.0.0.1` / `::1`）反代传入的 `X-Forwarded-For` 与 `X-Forwarded-Proto` 请求头，允许反代终止 TLS 后以明文 HTTP 回源。
- `-public-url https://vpn.example.com`：向节点下发外部 HTTPS 入口地址（默认 `443` 端口），使控制面与 `/relay` 中继均走反代域名，而非内部端口 `15662`。
- `-stun-public-host 203.0.113.10`：HTTP 控制流与 WebSocket `/relay` 走域名 `https://vpn.example.com`，而 **UDP STUN（`3478/3479`）直接指向 VPS 公网 IP**（请在云防火墙放行 `3478/UDP` 与 `3479/UDP`）。当域名套了 CDN/WAF 或反代部署在另一台入口主机时必须指定此项；若源站完全没有公网 UDP IP（例如纯内网穿透或 Cloudflare Tunnel），直接传 `-stun= -stun-alt=` 关闭自建 STUN，客户端会自动回退至公共 STUN。

### 2.2 模式二：管理后台独立端口隔离模式

**适用场景**：不希望在公网域名暴露 `/admin/`，或希望将管理后台绑定到独立内网 / Zero-Trust 域名（如 `admin.example.com`）。

```sh
acktier-server \
  -listen 127.0.0.1:15662 \
  -admin-listen 127.0.0.1:15663 \
  -trusted-proxies loopback \
  -public-url https://vpn.example.com \
  -stun-public-host 203.0.113.10 \
  -stun 0.0.0.0:3478 \
  -stun-alt 0.0.0.0:3479 \
  -data /opt/acktier/data/server.sqlite
```

此时 `:15663` 管理台有三种常见访问方式：
1. **完全不暴露公网（最安全）**：反代只将 `https://vpn.example.com` 转发到 `http://127.0.0.1:15662`；管理员通过 SSH 隧道（`ssh -L 15663:127.0.0.1:15663 user@203.0.113.10`）访问管理台。
2. **独立管理域名**：在反代中新建站点 `https://admin.example.com` → `http://127.0.0.1:15663`（可叠加 Zero-Trust / SSO / IP 白名单）。
3. **同域名按路径分流**：在反代中将 `/admin/` 转发至 `http://127.0.0.1:15663`，其余 `/` 转发至 `http://127.0.0.1:15662`。

### 2.3 模式三：Docker 容器网络反代模式

当反代容器（如 Caddy / NPM / 1Panel OpenResty / Traefik）与 `acktier-server` 容器通过 Docker 桥接网络互通时，不能仅绑定 `127.0.0.1`，需监听容器网卡并将私网网段设为受信任代理：

```sh
acktier-server \
  -listen 0.0.0.0:15662 \
  -admin-listen same \
  -trusted-proxies private \
  -public-url https://vpn.example.com \
  -stun-public-host 203.0.113.10 \
  -stun 0.0.0.0:3478 \
  -stun-alt 0.0.0.0:3479 \
  -data /opt/acktier/data/server.sqlite
```

> **安全机制说明**：`acktier-server` 会直接拒绝任何来源 IP 不在 `-trusted-proxies` 范围内的非 TLS 明文请求，且访问 `/admin/` 强制校验反代传入的 `X-Forwarded-Proto: https`。在 Docker 部署时，请只向宿主机公网发布 `3478:3478/udp` 和 `3479:3479/udp`，不要将 `15662/tcp` 直接映射到宿主机 `0.0.0.0`（若宿主机反代访问容器，映射 `-p 127.0.0.1:15662:15662` 即可）。

### 2.4 使用 `-config server.json` 与官方 Docker 镜像启动

除命令行参数外，推荐使用 JSONC 配置文件 [`deploy/config/server.example.json`](../deploy/config/server.example.json) 统一管理上述反代参数（完整字段表见 [Docker 与 JSON/JSONC 配置指南](DOCKER_AND_CONFIG_ZH.md)）：

```jsonc
{
  "listen": "0.0.0.0:15662",
  "adminListen": "same",
  "trustedProxies": ["loopback", "private"],
  "publicUrl": "https://vpn.example.com",
  "stun": "0.0.0.0:3478",
  "stunAlt": "0.0.0.0:3479",
  "stunPublicHost": "203.0.113.10",
  "data": "/var/lib/acktier-server/server.sqlite",
  "managedOwner": true,
  "centerNode": false
}
```

- **宿主机直接运行**：`acktier-server -config /etc/acktier/server.json`
- **GHCR Docker 容器运行**：挂载 `/etc/acktier/server.json` 会通过 `ACKTIER_SERVER_CONFIG` 自动加载。可直接选用仓库编排模板：
  - 对接宿主机/现有反代容器：[`deploy/docker/docker-compose.server.yml`](../deploy/docker/docker-compose.server.yml)
  - 内置 Caddy 自动签发域名 HTTPS 一键编排：[`deploy/docker/docker-compose.caddy.yml`](../deploy/docker/docker-compose.caddy.yml)

---

## 3. 各反向代理工具配置示例

仓库 [`deploy/reverse-proxy/`](../deploy/reverse-proxy/README.md) 目录提供了可直接复制使用的配置模板：
- Caddy：[`deploy/reverse-proxy/Caddyfile`](../deploy/reverse-proxy/Caddyfile)
- Nginx / OpenResty：[`deploy/reverse-proxy/nginx.conf`](../deploy/reverse-proxy/nginx.conf)
- Traefik 动态配置：[`deploy/reverse-proxy/traefik-dynamic.yml`](../deploy/reverse-proxy/traefik-dynamic.yml)
- Apache `httpd`：[`deploy/reverse-proxy/apache-vhost.conf`](../deploy/reverse-proxy/apache-vhost.conf)

以下均以模式一后端 `http://127.0.0.1:15662`（Docker 同网络可替换为 `http://acktier-server:15662`）和域名 `vpn.example.com` 为例。

### 3.1 Lucky / Nginx Proxy Manager (NPM) / 1Panel / 宝塔面板

在图形界面新建反向代理规则时，按以下字段填写即可：

| 配置项 | 填写值 / 开关要求 |
| --- | --- |
| **前端监听地址 / 域名** | `https://vpn.example.com`（端口 `443`，开启 SSL 自动签发续期及 HTTP 强制跳 HTTPS） |
| **后端目标地址** | `http://127.0.0.1:15662` |
| **WebSocket 支持** | **开启**（Lucky 默认支持；NPM 勾选 **Websockets Support**；1Panel / 宝塔在反代配置中开启 WebSocket） |
| **转发请求头** | 保持传递 `Host` 与 `X-Forwarded-Proto: https`（上述面板启用 HTTPS 反代后均默认附带） |
| **代理缓冲与长连接超时** | 无需手动关闭缓冲；建议将读取超时（`proxy_read_timeout`）调为 `3600s`（保持默认亦可） |

> **长连接与缓冲说明**：
> - `acktier-server` 的控制流响应已自动附带 `X-Accel-Buffering: no` 响应头，Nginx / OpenResty 会自动关闭代理缓冲，实时推送拓扑变更。
> - 将 `proxy_read_timeout` 设为 `3600s` 可减少空闲重连次数；即使保持面板默认的 `60s` 超时，`acktierd` 也会在流断开时自动无感续连，**不会清空或打断已建立的数据面连接**。

### 3.2 Caddy (`Caddyfile`)

Caddy 默认自动签发 HTTPS 证书、自动透传 WebSocket 升级头与 `X-Forwarded-Proto: https`，且流式响应零缓冲，仅需 **3 行配置**：

```caddyfile
vpn.example.com {
	reverse_proxy 127.0.0.1:15662
}
```

### 3.3 原生 Nginx (`nginx.conf`)

请确保在 `http {}` 块内包含 `$connection_upgrade` 映射，以便同一站点同时兼容普通 HTTP 流（`/api/v1/*`、`/admin/`）与 WebSocket 升级（`/relay`）：

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      '';
}

server {
    listen 80;
    listen [::]:80;
    server_name vpn.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    listen [::]:443 ssl;
    http2 on;
    server_name vpn.example.com;

    ssl_certificate     /etc/nginx/ssl/vpn.example.com.fullchain.pem;
    ssl_certificate_key /etc/nginx/ssl/vpn.example.com.key;

    location / {
        proxy_pass http://127.0.0.1:15662;
        proxy_http_version 1.1;

        # WebSocket (/relay) 升级支持
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;

        # 真实客户端信息与 HTTPS 协议头（/admin/ 必需）
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        # 控制流与中继长连接超时（服务端已自带 X-Accel-Buffering: no）
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }
}
```

### 3.4 Traefik、Apache 与 Cloudflare Tunnel 要点

- **Traefik**（完整模板见 [`deploy/reverse-proxy/traefik-dynamic.yml`](../deploy/reverse-proxy/traefik-dynamic.yml)）：将 HTTP Service 指向 `http://acktier-server:15662`，Router 绑定 `Host(\`vpn.example.com\`)` 与 `tls.certresolver`。Traefik 原生支持 WebSocket 与 `X-Forwarded-Proto: https`，无需额外中间件。
- **Apache `httpd`**（完整模板见 [`deploy/reverse-proxy/apache-vhost.conf`](../deploy/reverse-proxy/apache-vhost.conf)）：启用 `mod_proxy`、`mod_proxy_http`、`mod_proxy_wstunnel` 与 `mod_headers`，设置 `RequestHeader set X-Forwarded-Proto "https"` 并通过 `ProxyPass /relay ws://127.0.0.1:15662/relay`（或 Apache 2.4.47+ `upgrade=websocket`）转发 WebSocket。
- **Cloudflare Tunnel / CDN**：在后台开启域名的 **WebSockets** 开关（或直接在 `server.json` 配置 `cfTunnelToken`）。由于 Cloudflare Tunnel 不转发 UDP STUN，若源站无公网 IP，请在 `acktier-server` 中设置 `-stun= -stun-alt=`（或 `"stun": "", "stunAlt": ""`）；节点会自动使用公共 STUN 探测直连打洞，无法直连时自动走 `https://vpn.example.com/relay` 中继。

---

## 4. 客户端接入与管理后台访问

由于反代在标准 `443` 端口提供正规公网 CA 签发的 HTTPS 证书，客户端连接时**无需填写端口号，也无需携带 `-tls-ca` 参数**：

1. **访问 Web 管理后台**：
   浏览器直接打开 `https://vpn.example.com/admin/`（单后端端口模式），使用 `server-credentials.json` 中的初始管理员密码登录并生成入网码。
2. **节点接入组网**：
   ```sh
   # 首次提交入网申请
   sudo acktierd up --server https://vpn.example.com --auth-key "<ENROLLMENT_KEY>"

   # 管理员审批并签名发布策略后，日常连接（或写入 systemd 的 -server 参数）
   sudo acktierd up --server https://vpn.example.com
   ```

---

## 5. 常见问题速查

- **访问 `/admin/` 提示需要 HTTPS 或连接被拒绝**：检查反代是否正确传递了 `X-Forwarded-Proto: https`，以及反代来源 IP 是否匹配 `-trusted-proxies`（宿主机本机用 `loopback`，Docker 桥接网络用 `private`）。
- **节点能看到列表但无法走中心中继（`/relay` 失败）**：检查面板或 Nginx 是否开启了 **WebSocket 支持**（`Upgrade` / `Connection` 请求头）。
- **`acktierd netcheck` 显示自建 STUN 超时**：确认云安全组和系统防火墙已放行 `3478/UDP` 与 `3479/UDP`，且 `-stun-public-host` 填写的是 VPS 真实公网 IP 而非套了 CDN 的域名。
