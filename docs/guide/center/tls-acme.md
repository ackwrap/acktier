# TLS 证书与内置 ACME

除了 `127.0.0.1` 本机回环测试外，中心与节点、中继以及管理台之间必须启用 TLS。`acktier-server` 原生支持外部证书**零断流热重载**，同时也提供可选的**内置 ACME 自动签发（支持域名与公网 IP 证书）**。

## 证书方案选型

| 方案 | 适用场景 | 是否需开放 `80/443` | 节点是否需 `-tls-ca` | 推荐度 |
| --- | --- | --- | --- | --- |
| **方案 1：域名证书 / 外部 PEM 文件**（`-tls-cert` + `-tls-key`） | 已有域名证书（`acme.sh` / `certbot` / 云证书）或企业 PKI | **否**（仅开 `15662` 等业务端口） | 正规 CA 无需；私有 CA 需要 | **生产首选** |
| **方案 2：离线私有 CA 自签证书**（`-tls-cert` + `-tls-key`） | 纯公网 IP 部署、无域名且不便开放 `80`/`443` | **否** | 需要分发 `ca.crt` | **纯 IP 稳妥方案** |
| **方案 3：内置 ACME 自动签发**（`-acme-hosts`） | 希望零外部工具自动申请与续期 Let's Encrypt 证书 | **是**（需公网可达 `80/TCP` 或 `443/TCP`） | **否**（系统原生信任） | **可选增强** |

## 方案 1 & 2：外部 PEM 证书与零断流热重载

`acktier-server` 会每 **15 秒**检查 `-tls-cert` 与 `-tls-key` 文件的修改时间与大小，变化时原子替换内存中的证书，**已有控制流、中心中继与后台会话完全不断流**。在 Linux/macOS 下也可通过 `SIGHUP` 立即触发重载：

```sh
sudo systemctl kill -s HUP acktier-server
```

若证书文件处于写入半截或格式损坏状态，服务端会记录告警并继续使用上一份有效证书，不会中断业务。

### 离线生成私有 CA 与纯 IP 证书示例

如果你没有域名且不想开放 `80`/`443`，可以在**受信任的离线管理机**上签发私有 CA 与中心证书（将 `203.0.113.10` 替换为中心实际公网 IP；**切勿将 `ca.key` 上传到中心服务器**）：

```sh
mkdir -p ./acktier-pki && chmod 700 ./acktier-pki

# 1. 生成私有根 CA
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
  -keyout ./acktier-pki/ca.key -out ./acktier-pki/ca.crt \
  -subj "/CN=AckTier Private CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"
chmod 600 ./acktier-pki/ca.key

# 2. 生成服务端扩展配置与 CSR
cat > ./acktier-pki/server.ext <<'EOF'
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=IP:203.0.113.10,IP:127.0.0.1,DNS:localhost
EOF

openssl req -newkey rsa:2048 -nodes \
  -keyout ./acktier-pki/server.key -out ./acktier-pki/server.csr \
  -subj "/CN=203.0.113.10"

# 3. 签发服务端证书
openssl x509 -req -in ./acktier-pki/server.csr \
  -CA ./acktier-pki/ca.crt -CAkey ./acktier-pki/ca.key -CAcreateserial \
  -out ./acktier-pki/server.crt -days 825 -sha256 \
  -extfile ./acktier-pki/server.ext

rm -f ./acktier-pki/server.csr ./acktier-pki/server.ext
```

仅将 `server.crt` 与 `server.key` 上传至中心 `/opt/acktier/tls/`；将 `ca.crt` 分发给接入节点并通过 `-tls-ca` 指定。

## 方案 3：内置 ACME 自动签发（可选）

`acktier-server` 支持通过 RFC 8555 自动申请和续期 Let's Encrypt 证书，既支持**域名**，也支持 **Let's Encrypt `shortlived` 公网 IPv4 / IPv6 证书**（检测到 `-acme-hosts` 包含 IP 时自动启用 `shortlived` 配置，6 天有效期，剩余不足 1/3 约每 4 天自动续期）。

### ACME 常用参数

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `-acme-hosts` | `""` | 逗号分隔的公网 IPv4/IPv6 或域名（如 `203.0.113.10,2001:db8::1` 或 `mesh.example.com`），与 `-tls-cert`/`-tls-key` 互斥 |
| `-acme-email` | `""` | 可选，注册 ACME 账号的联系邮箱 |
| `-acme-http` | `""` | `HTTP-01` 验证监听地址（如 `:80`），仅响应 `/.well-known/acme-challenge/` |
| `-acme-tls-alpn` | `""` | 可选专用 `TLS-ALPN-01` 监听地址（如 `:443`） |
| `-acme-profile` | 自动 | 为空且包含 IP 时自动使用 `shortlived` |
| `-acme-staging` | `false` | 使用 Let's Encrypt Staging 测试环境（推荐首次调试先开启，避免触发生产限频） |
| `-acme-cache-dir` | `<data同级>/acme` | 存放账号密钥与证书缓存的 `0700` 目录 |

### 三种常见 ACME 拓扑

#### 拓扑 A：业务保留 `15662`/`15663`，通过 `80/TCP` 完成 `HTTP-01` 验证（支持 IPv4+IPv6 双栈）

```sh
/opt/acktier/bin/acktier-server \
  -listen :15662 -admin-listen :15663 \
  -public-host 203.0.113.10 \
  -stun :15662 -stun-alt :15663 \
  -acme-hosts 203.0.113.10,2001:db8::1 \
  -acme-http :80 \
  -data /opt/acktier/data/server.sqlite \
  -credentials-file /opt/acktier/data/server-credentials.json
```

#### 拓扑 B：业务保留 `15662`/`15663`，通过专用 `:443` 完成 `TLS-ALPN-01` 验证

当云商屏蔽 `80/TCP` 时使用 `-acme-tls-alpn :443`：

```sh
/opt/acktier/bin/acktier-server \
  -listen :15662 -admin-listen :15663 \
  -public-host 203.0.113.10 \
  -stun :15662 -stun-alt :15663 \
  -acme-hosts 203.0.113.10 \
  -acme-tls-alpn :443 \
  -data /opt/acktier/data/server.sqlite \
  -credentials-file /opt/acktier/data/server-credentials.json
```

#### 拓扑 C：极简 2 端口方案（`443` + `15663`）

直接在 `-listen :443` 上复用 `TLS-ALPN-01` 与节点 HTTPS/中继及主 STUN，无需开启 `80/TCP`：

```sh
/opt/acktier/bin/acktier-server \
  -listen :443 -admin-listen :15663 \
  -public-host 203.0.113.10 \
  -stun :443 -stun-alt :15663 \
  -acme-hosts 203.0.113.10 \
  -acme-email ops@example.com \
  -data /opt/acktier/data/server.sqlite \
  -credentials-file /opt/acktier/data/server-credentials.json
```

> [!WARNING]
> **非 root 绑定 80 / 443 端口**
>
> 使用内置 ACME 监听 `80` 或 `443` 端口时，不要直接以 `root` 运行 `acktier-server`，请在 `systemd` 的 `[Service]` 段添加：
> ```ini
> AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
> CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
> RuntimeDirectory=acktier
> NoNewPrivileges=true
> ```

---

[← 返回中文专题文档目录](../../README.md)
