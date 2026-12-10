# AckTier Docker Deployment & JSON/JSONC Configuration Guide

> 简体中文版：[AckTier Docker 容器部署与 JSON/JSONC 配置文件指南](DOCKER_AND_CONFIG_ZH.md) | Back to main guide: [User & Deployment Guide (English)](USER_GUIDE.md) | [Install & Operate](INSTALL.md)

This guide covers deploying `acktier-server` (center) and `acktierd` (client, subnet router, and exit node) with official GHCR multi-arch Docker images or the repository's multi-target `Dockerfile`, and documents the complete **JSON / JSONC configuration file** format for both binaries.

---

## 1. Docker Images & Container Deployment

### 1.1 Official GHCR Images & Local Multi-Target Builds

The release workflow calls `.github/workflows/docker.yml` to publish `linux/amd64` and `linux/arm64` images to GitHub Container Registry. For a stable release tag `vX.Y.Z`, use `:X.Y.Z` or `:latest`; `:main` is also set when releasing the tip of `main`. Promoting `devel` to `main` does not build the images a second time.

| GHCR Image | `Dockerfile` Target | Contents & Role |
| --- | --- | --- |
| `ghcr.io/ackwrap/acktier-server:latest` | `--target server` | Pure `acktier-server` center image (control stream, WebSocket `/relay`, dual-port STUN, Web admin console `/admin/`, and built-in ACME) |
| `ghcr.io/ackwrap/acktierd:latest` | `--target client` | `acktierd` node daemon & CLI with `iproute2`, `iptables`, and `nftables` for OS TUN (`-tun os`), subnet routing, and exit-node forwarding (`/dev/net/tun` + `CAP_NET_ADMIN`), plus unprivileged `-tun memory` |

To build either image locally from the root [`Dockerfile`](../Dockerfile):

```sh
# Build pure center server image
docker build --target server -t acktier-server:local .

# Build client / router image
docker build --target client -t acktierd:local .
```

### 1.2 Automatic Config Discovery & CLI Overrides in Containers

- **Server container (`acktier-server`)**: Sets `ACKTIER_SERVER_CONFIG=/etc/acktier/server.json`. Mounting a config file at `/etc/acktier/server.json` loads it automatically on startup. Any explicit CLI flags appended to `docker run` override values from the file, and offline subcommands work directly:
  ```sh
  # Stop the running server container first (SQLite exclusive lock), then reset admin password
  docker run --rm -v acktier-server-data:/var/lib/acktier-server \
    ghcr.io/ackwrap/acktier-server:latest reset-password -data /var/lib/acktier-server/server.sqlite
  ```
- **Client container (`acktierd`)**: Sets `ACKTIER_CONFIG=/etc/acktier/client.json`. Mounted `/etc/acktier/client.json` is loaded automatically in daemon mode while CLI control subcommands inside the container work normally:
  ```sh
  docker exec acktierd acktierd status
  docker exec acktierd acktierd ping <peer-name-or-overlay-ip>
  ```

### 1.3 Quick Start: Pure Server Container (`acktier-server`)

Ready-to-use Compose stacks:
- Standalone center (behind host Nginx / Caddy / NPM / panels, or with built-in IP ACME): [`deploy/docker/docker-compose.server.yml`](../deploy/docker/docker-compose.server.yml)
- Center + Caddy automatic domain HTTPS stack: [`deploy/docker/docker-compose.caddy.yml`](../deploy/docker/docker-compose.caddy.yml)

Single-container example (proxied by a host reverse proxy on loopback + direct UDP STUN, using [`deploy/config/server.example.json`](../deploy/config/server.example.json)):

```sh
docker run -d --name acktier-server --restart unless-stopped \
  -p 127.0.0.1:15662:15662/tcp \
  -p 3478:3478/udp -p 3479:3479/udp \
  -v /opt/acktier/server.json:/etc/acktier/server.json:ro \
  -v acktier-server-data:/var/lib/acktier-server \
  ghcr.io/ackwrap/acktier-server:latest
```

> **Tip**: Pure server containers typically run without `/dev/net/tun`; set `"centerNode": false` in `server.json`. For domain reverse-proxy setup vs. built-in pure-IP ACME, see the [Reverse Proxy Deployment Guide](REVERSE_PROXY.md).

### 1.4 Quick Start: Client / Subnet Router / Exit Node Container (`acktierd`)

See [`deploy/docker/docker-compose.client.yml`](../deploy/docker/docker-compose.client.yml) and [`deploy/config/client.example.json`](../deploy/config/client.example.json):

```sh
# 1. OS TUN mode (overlay networking, subnet routing, and exit node; add --network host when routing host LANs)
docker run -d --name acktierd --restart unless-stopped \
  --cap-add NET_ADMIN --device /dev/net/tun:/dev/net/tun \
  --sysctl net.ipv4.ip_forward=1 \
  -v /opt/acktier/client.json:/etc/acktier/client.json:ro \
  -v acktier-client-data:/var/lib/acktier \
  ghcr.io/ackwrap/acktierd:latest

# 2. Unprivileged userspace memory TUN mode (no /dev/net/tun or CAP_NET_ADMIN required)
docker run -d --name acktierd-mem --restart unless-stopped \
  -v acktier-client-data:/var/lib/acktier \
  ghcr.io/ackwrap/acktierd:latest -tun memory -upnp=false -lan-discovery=false -server https://vpn.example.com
```

---

## 2. JSON / JSONC Configuration File Mechanics

Both `acktier-server` and `acktierd` accept a declarative configuration file for all daemon settings:

- **Loading & Environment Fallbacks**:
  - Server: `acktier-server -config /path/to/server.json`, falling back to `ACKTIER_SERVER_CONFIG` when `-config` is omitted and the target file exists.
  - Client: `acktierd -config /path/to/client.json` (or `acktierd daemon -config ...`), falling back to `ACKTIER_CONFIG` when `-config` is omitted and the target file exists.
- **JSONC Comments Supported**: Both standard JSON and JSONC (`//` line comments and `/* ... */` block comments) are supported natively—copy [`deploy/config/*.example.json`](../deploy/config/) directly and customize.
- **Strict Unknown-Key Rejection**: Unknown keys fail startup immediately so typos are caught right away rather than silently ignored.
- **Precedence (highest to lowest)**: **Explicit CLI `-flag` arguments** > **Values in `-config` / env config file** > **Built-in defaults**.

---

## 3. Server Configuration Reference (`server.json`)

Example templates:
- Reverse-proxy / standard center: [`deploy/config/server.example.json`](../deploy/config/server.example.json)
- Pure public IP with built-in ACME: [`deploy/config/server-acme-ip.example.json`](../deploy/config/server-acme-ip.example.json)

```jsonc
{
  // Single-port reverse-proxy setup (domain TLS terminated by Caddy / Nginx / NPM / Traefik)
  "listen": "0.0.0.0:15662",
  "adminListen": "same",
  "trustedProxies": ["loopback", "private"],
  "publicUrl": "https://vpn.example.com",
  "stun": "0.0.0.0:3478",
  "stunAlt": "0.0.0.0:3479",
  "stunPublicHost": "203.0.113.10", // Direct VPS public IP for UDP STUN behind a domain proxy/CDN
  "data": "/var/lib/acktier-server/server.sqlite",
  "credentialsFile": "/var/lib/acktier-server/server-credentials.json",
  "managedOwner": true,
  "centerNode": false
}
```

### 3.1 Listeners, Reverse Proxy & STUN Fields

| JSON Key | Type | CLI Flag | Description |
| --- | --- | --- | --- |
| `listen` | `string` | `-listen` | Node control & `/relay` bind address (e.g. `"127.0.0.1:15662"`, `":15662"`) |
| `adminListen` | `string` | `-admin-listen` | `/admin/` listener address; `"same"` shares `listen`, `""` disables the separate listener |
| `trustedProxies` | `string \| string[]` | `-trusted-proxies` | Proxies trusted for `X-Forwarded-For`/`Proto` and HTTP termination: `"loopback"`, `"private"`, or CIDRs |
| `publicUrl` | `string` | `-public-url` | External HTTPS base URL advertised to nodes (e.g. `"https://vpn.example.com"`) |
| `publicHost` | `string` | `-public-host` | Externally reachable hostname or public IP for direct (non-proxied) deployments |
| `stun` / `stunAlt` | `string` | `-stun` / `-stun-alt` | Primary and secondary UDP STUN bind addresses (`"0.0.0.0:3478"` / `"0.0.0.0:3479"`, `""` to disable) |
| `stunPublicHost` | `string` | `-stun-public-host` | Direct public IP/hostname advertised for primary UDP STUN behind a domain proxy or CDN |
| `stunAltPublicHost` | `string` | `-stun-alt-public-host` | Public IP/hostname advertised for secondary STUN (defaults to `stunPublicHost` when empty) |

### 3.2 Storage, Database & Signing Fields

| JSON Key | Type | CLI Flag | Description |
| --- | --- | --- | --- |
| `data` | `string` | `-data` | SQLite database path (default `"./data/center/server.sqlite"`) |
| `dbDriver` | `string` | `-db-driver` | Storage backend: `"auto"` (default), `"sqlite"`, or `"postgres"` |
| `dbDsn` | `string` | `-db-dsn` | Database DSN connection string (e.g. `postgres://...` when using PostgreSQL) |
| `masterKeyFile` | `string` | `-master-key-file` | Path to master key file protecting stored managed signing keys and secrets |
| `credentialsFile` | `string` | `-credentials-file` | File path where the initial generated admin password is written on first boot |
| `adminPasswordFile` | `string` | `-admin-password-file` | Read initial/reset admin password from a file (ideal for Docker/K8s secrets) |
| `resetAdminPassword` | `bool` | `-reset-admin-password` | Reset the admin password on startup |
| `managedOwner` | `bool` | `-managed-owner` | Non-interactively initialize default center-managed Owner signing |
| `managedSigner` | `string` | `-managed-signer` | Optional path to external managed Owner signing key file |
| `centerNode` | `bool` | `-center-node` | Run an embedded center overlay node; **set `false` in pure server containers without TUN** |
| `allowKeylessJoin` | `bool` | `-allow-keyless-join` | Allow nodes to submit pending join requests without a pre-auth key |
| `disableRelayData` | `bool` | `-disable-relay-data` | Keep policy, STUN, and hole-punch signaling while disabling center data-plane relaying |
| `multiTenant` | `bool` | `-multi-tenant` | Enable multi-tenant center mode |
| `baseDomain` | `string` | `-base-domain` | Base domain for multi-tenant / subdomain routing |
| `delegateController` | `string` | `-delegate-controller` | Delegated controller configuration |

### 3.3 Built-in TLS, Pure-IP ACME & Cloudflare Tunnel Fields

| JSON Key | Type | CLI Flag | Description |
| --- | --- | --- | --- |
| `tlsCert` / `tlsKey` | `string` | `-tls-cert` / `-tls-key` | External TLS certificate chain & private key PEM files (zero-downtime hot-reload every 15s and on `SIGHUP`) |
| `acmeHosts` | `string \| string[]` | `-acme-hosts` | Domain(s) or public IPv4/IPv6 address(es) for built-in ACME; **pure public IPs automatically use Let's Encrypt's `shortlived` profile** |
| `acmeEmail` | `string` | `-acme-email` | Optional ACME account contact email |
| `acmeHttp` | `string` | `-acme-http` | ACME `http-01` challenge bind address (e.g. `"0.0.0.0:80"`) |
| `acmeTlsAlpn` | `string` | `-acme-tls-alpn` | ACME `tls-alpn-01` challenge bind address (e.g. `"0.0.0.0:443"`) |
| `acmeProfile` | `string` | `-acme-profile` | Explicit ACME profile override (auto-selects `"shortlived"` for pure IP targets when omitted) |
| `acmeStaging` | `bool` | `-acme-staging` | Use Let's Encrypt staging directory for testing without rate limits |
| `acmeDirectory` | `string` | `-acme-directory` | Custom ACME directory URL |
| `acmeCacheDir` | `string` | `-acme-cache-dir` | Directory storing cached ACME certificates and account keys |
| `cfTunnelToken` | `string` | `-cf-tunnel-token` | Cloudflare Named Tunnel token (runs managed `cloudflared` connector) |
| `cfQuickTunnel` | `bool` | `-cf-quick-tunnel` | Start an accountless `trycloudflare.com` Quick Tunnel for testing |
| `cfCloudflaredBin` | `string` | `-cf-cloudflared-bin` | Path to local `cloudflared` binary |
| `cfAutoDownload` | `bool` | `-cf-auto-download` | Automatically download official `cloudflared` binary when missing |

---

## 4. Client Configuration Reference (`client.json`)

Example template: [`deploy/config/client.example.json`](../deploy/config/client.example.json)

```jsonc
{
  "server": "https://vpn.example.com",
  "hostname": "office-gw",
  "state": "/var/lib/acktier/state.json",
  "tun": "os",
  "udp": ":15664",
  "hy2": ":15665",
  "relayMode": "auto",
  "advertiseRoutes": ["192.168.10.0/24"],
  "advertiseExitNode": false,
  "exitForwarding": "auto"
}
```

### 4.1 Enrollment, Identity, Virtual NIC & LocalAPI Fields

| JSON Key | Type | CLI Flag | Description |
| --- | --- | --- | --- |
| `server` | `string` | `-server` | Center server URL (e.g. `"https://vpn.example.com"`) |
| `authKey` | `string` | `-auth-key` | Pre-authorization enrollment key for initial join (can be removed once persisted in `state`) |
| `hostname` | `string` | `-hostname` | Override device hostname reported to the center |
| `state` | `string` | `-state` | Persistent node state file storing identity keys, pinned Owner key, and authorization |
| `requireJoined` | `bool` | `-require-joined` | Fail startup unless `state` already holds an enrolled node identity |
| `tlsCa` | `string` | `-tls-ca` | Custom/private CA PEM file for verifying the center's TLS certificate |
| `controlLeaseTtl` | `string` | `-control-lease-ttl` | Maximum duration to retain signed authorization while offline from center (default `"4h"`) |
| `trustedDir` | `string` | `-trusted-dir` | Local signing & policy directory when paired as the network's Trusted Node |
| `tun` | `string` | `-tun` | TUN backend: `"auto"` (default), `"os"` (kernel TUN), or `"memory"` (unprivileged userspace) |
| `ifname` | `string` | `-ifname` | Custom OS virtual interface name (`acktier*` by default on Linux/Windows) |
| `mtu` | `int` | `-mtu` | Virtual interface MTU (default `1280`) |
| `ipc` | `string` | `-ipc` | Local IPC socket / named pipe path |
| `api` | `string` | `-api` | Loopback LocalAPI HTTP bind address (default `"127.0.0.1:41920"`) |

### 4.2 Direct Transports, NAT Traversal, Relay, Subnet & Exit-Node Fields

| JSON Key | Type | CLI Flag | Description |
| --- | --- | --- | --- |
| `udp` / `tcp` | `string` | `-udp` / `-tcp` | Direct UDP and TCP peer bind addresses (`""` disables the listener) |
| `hy2` / `anytls` | `string` | `-hy2` / `-anytls` | Hysteria 2 (QUIC/UDP) and AnyTLS (TLS/TCP) bind addresses (`""` disables the listener) |
| `upnp` | `bool` | `-upnp` | Request UPnP / NAT-PMP / PCP router port mappings automatically (default `true`) |
| `lanDiscovery` | `bool` | `-lan-discovery` | Enable L2 local-LAN peer discovery (default `true`) |
| `publicStun` | `bool` | `-public-stun` | Allow public STUN fallback for NAT discovery |
| `stunServers` | `string \| string[]` | `-stun-servers` | Additional custom STUN server addresses |
| `savedListeners` | `bool` | `-saved-listeners` | Reuse listener ports persisted in `state` across restarts |
| `liveListeners` | `bool` | `-live-listeners` | Keep configured direct transport listeners active continuously |
| `relayMode` | `string` | `-relay-mode` | Peer Mesh stepping-stone relay mode: `"auto"` (default), `"on"`, or `"off"` |
| `relayMaxMbps` | `int` | `-relay-max-mbps` | Bandwidth cap in Mbps for forwarding Peer Mesh transit traffic (`0` = unlimited) |
| `canRelay` | `bool` | `-can-relay` | Advertise Peer Mesh relay capability to peers |
| `advertiseRoutes` | `string \| string[]` | `-advertise-routes` | LAN subnet CIDRs to advertise (e.g. `["192.168.10.0/24", "10.10.0.0/16"]`) |
| `advertiseExitNode` | `bool` | `-advertise-exit-node` | Advertise this node as a full-tunnel exit node (requires `0.0.0.0/0` / `::/0` policy approval) |
| `exitNode` | `string` | `-exit-node` | Exit node name or ID to route internet traffic through (`"none"` or `""` disables) |
| `allowLanAccess` | `bool` | `-allow-lan-access` | Keep directly connected local LANs reachable while using an exit node (default `true`) |
| `exitForwarding` | `string` | `-exit-forwarding` | Gateway forwarding engine: `"auto"` (prefers Linux kernel `nftables`), `"userspace"`, or `"kernel"` |
| `exitUpstream` | `string` | `-exit-upstream` | Chain exit-node outbound traffic through an upstream SOCKS5/HTTP proxy |
| `sub2proxy` | `string` | `-sub2proxy` | Subscription source for upstream exit proxy chaining |
| `exitUpstreamMode` | `string` | `-exit-upstream-mode` | Upstream exit proxy routing/forwarding mode |
| `exitUpstreamDns` | `string` | `-exit-upstream-dns` | Upstream DNS resolver used for exit proxy forwarding |

---

## 5. Official `deploy/` Templates Index

| Template File | Purpose |
| --- | --- |
| [`deploy/config/server.example.json`](../deploy/config/server.example.json) | Server JSONC template (reverse-proxy HTTPS + direct UDP STUN) |
| [`deploy/config/server-acme-ip.example.json`](../deploy/config/server-acme-ip.example.json) | Server JSONC template for IP-only built-in Let's Encrypt `shortlived` ACME |
| [`deploy/config/client.example.json`](../deploy/config/client.example.json) | Client / subnet router / exit-node JSONC template |
| [`deploy/docker/docker-compose.server.yml`](../deploy/docker/docker-compose.server.yml) | Standalone `acktier-server` Docker Compose stack |
| [`deploy/docker/docker-compose.caddy.yml`](../deploy/docker/docker-compose.caddy.yml) | `acktier-server` + Caddy automatic domain TLS Docker Compose stack |
| [`deploy/docker/docker-compose.client.yml`](../deploy/docker/docker-compose.client.yml) | `acktierd` Docker Compose stack for container nodes and subnet routers |
| [`deploy/reverse-proxy/README.md`](../deploy/reverse-proxy/README.md) | Reverse-proxy template overview and GUI panel checklist |
| [`deploy/reverse-proxy/Caddyfile`](../deploy/reverse-proxy/Caddyfile) | Ready-to-use Caddy reverse-proxy configuration |
| [`deploy/reverse-proxy/nginx.conf`](../deploy/reverse-proxy/nginx.conf) | Native Nginx / OpenResty configuration (with WebSocket `/relay`) |
| [`deploy/reverse-proxy/traefik-dynamic.yml`](../deploy/reverse-proxy/traefik-dynamic.yml) | Traefik dynamic router & service configuration |
| [`deploy/reverse-proxy/apache-vhost.conf`](../deploy/reverse-proxy/apache-vhost.conf) | Apache `httpd` (`mod_proxy_wstunnel`) VirtualHost template |
