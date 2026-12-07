# AckTier Reverse Proxy Deployment Guide (Caddy / Nginx / Traefik / Panels)

> 简体中文版：[AckTier 反向代理部署指南（中文）](REVERSE_PROXY_ZH.md) | Back to main guide: [User & Deployment Guide (English)](USER_GUIDE.md) | [Docker & JSON Config Guide](DOCKER_AND_CONFIG.md)

This guide shows how to run `acktier-server` behind an existing TLS-terminating reverse proxy on port `443`—covering node control streams (`/api/v1/*`), WebSocket relay (`/relay`), and the Web admin console (`/admin/`).

---

## 1. Choosing Between Built-in IP ACME and a Reverse Proxy

- **IP-only deployments (no domain name)**: **No reverse proxy is needed.** `acktier-server` can obtain and auto-renew a publicly trusted Let's Encrypt `shortlived` IP certificate directly:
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
  See [Center TLS & Built-in ACME](TLS_AND_ACME.md) for full details, or start directly from [`deploy/config/server-acme-ip.example.json`](../deploy/config/server-acme-ip.example.json) with `acktier-server -config server.json`.
- **Domain deployments**: Let your existing reverse proxy or server panel (**Caddy**, **Nginx**, **Nginx Proxy Manager (NPM)**, **Traefik**, **Apache**, **Lucky**, **1Panel / Baota Panel**, or **Cloudflare Tunnel**) manage the domain TLS certificate on `:443` and forward HTTP traffic to `acktier-server` over loopback (`127.0.0.1`) or a Docker bridge network. This lets `acktier-server` share port `443` with other websites, avoids cross-user certificate file permissions, and lets clients connect to `https://vpn.example.com` without a custom port or `-tls-ca`. Checked-in templates are available under [`deploy/reverse-proxy/`](../deploy/reverse-proxy/README.md) and [`deploy/config/server.example.json`](../deploy/config/server.example.json).

---

## 2. `acktier-server` Backend Topologies

The examples below assume public URL `https://vpn.example.com` and VPS public IP `203.0.113.10`.

### 2.1 Mode 1: Single-Backend-Port Mode (Simplest, Recommended)

**Best for**: Caddy, Nginx Proxy Manager (NPM), Lucky, 1Panel, Baota, or any single-rule setup where node control (`/api/v1/*`), WebSocket relay (`/relay`), and the Web console (`https://vpn.example.com/admin/`) are served from **one** upstream target (`http://127.0.0.1:15662`).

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

Key flags:
- `-admin-listen same`: Mounts `/admin/` on the same listener as `-listen`, so your reverse proxy only needs a single upstream target (`http://127.0.0.1:15662`).
- `-trusted-proxies loopback`: Trusts `X-Forwarded-For` and `X-Forwarded-Proto` from local loopback proxies (`127.0.0.1` / `::1`) and permits proxied HTTP after TLS termination.
- `-public-url https://vpn.example.com`: Advertises the external HTTPS URL (port `443`) to nodes for control and `/relay` instead of the internal loopback port `15662`.
- `-stun-public-host 203.0.113.10`: Keeps HTTP control and WebSocket `/relay` on `https://vpn.example.com` while advertising the VPS's direct public IP for **UDP STUN (`3478/3479`)** (allow `3478/UDP` and `3479/UDP` in your firewall). Required when the domain sits behind a CDN/WAF or a separate proxy host. If the origin has no public UDP IP at all (e.g., NAT-only origin or Cloudflare Tunnel), pass `-stun= -stun-alt=` to disable self-hosted STUN—clients automatically fall back to public STUN.

### 2.2 Mode 2: Isolated Admin Listener Mode

**Best for**: Keeping `/admin/` off the public domain or exposing it only on a separate internal / Zero-Trust hostname (such as `admin.example.com`).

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

You can expose or restrict `:15663` in three ways:
1. **Never expose `:15663` publicly (most secure)**: Proxy `https://vpn.example.com` → `http://127.0.0.1:15662` only, and reach `/admin/` over an SSH tunnel (`ssh -L 15663:127.0.0.1:15663 user@203.0.113.10`).
2. **Separate admin / Zero-Trust domain**: Proxy `https://admin.example.com` → `http://127.0.0.1:15663` (optionally gated by SSO / Access policies / IP allowlists).
3. **Path-based split on one domain**: Route `/admin/` → `http://127.0.0.1:15663` (with extra proxy auth/IP rules) and `/` → `http://127.0.0.1:15662`.

### 2.3 Mode 3: Docker Container Reverse Proxy

When both the reverse proxy (Caddy, NPM, Traefik, OpenResty) and `acktier-server` run in Docker containers connected via a bridge network, bind all container interfaces and trust private proxy ranges:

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

> **Security enforcement**: `acktier-server` rejects direct non-TLS traffic from source IPs outside `-trusted-proxies`, and `/admin/` strictly requires `X-Forwarded-Proto: https`. In Docker, publish only `3478:3478/udp` and `3479:3479/udp` on the host's public interface; keep `15662/tcp` internal to the Docker network (or bind `-p 127.0.0.1:15662:15662` if proxied from the host).

### 2.4 Launching with `-config server.json` or Official Docker Images

Instead of passing individual CLI flags, you can load [`deploy/config/server.example.json`](../deploy/config/server.example.json) (full schema in the [Docker & JSON/JSONC Configuration Guide](DOCKER_AND_CONFIG.md)):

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

- **Host binary**: `acktier-server -config /etc/acktier/server.json`
- **GHCR Docker container**: Mounting `/etc/acktier/server.json` into `ghcr.io/ackwrap/acktier-server:latest` loads it automatically via `ACKTIER_SERVER_CONFIG`. Ready-to-run Compose files:
  - Standalone center behind an existing host/container proxy: [`deploy/docker/docker-compose.server.yml`](../deploy/docker/docker-compose.server.yml)
  - Turnkey center + Caddy automatic domain HTTPS stack: [`deploy/docker/docker-compose.caddy.yml`](../deploy/docker/docker-compose.caddy.yml)

---

## 3. Ready-to-Copy Reverse Proxy Configurations

Checked-in configuration templates are available in [`deploy/reverse-proxy/`](../deploy/reverse-proxy/README.md):
- Caddy: [`deploy/reverse-proxy/Caddyfile`](../deploy/reverse-proxy/Caddyfile)
- Nginx / OpenResty: [`deploy/reverse-proxy/nginx.conf`](../deploy/reverse-proxy/nginx.conf)
- Traefik dynamic config: [`deploy/reverse-proxy/traefik-dynamic.yml`](../deploy/reverse-proxy/traefik-dynamic.yml)
- Apache `httpd`: [`deploy/reverse-proxy/apache-vhost.conf`](../deploy/reverse-proxy/apache-vhost.conf)

All examples below forward `https://vpn.example.com` to Mode 1 backend `http://127.0.0.1:15662` (replace with `http://acktier-server:15662` on a shared Docker network).

### 3.1 Caddy (`Caddyfile`)

Caddy automatically provisions Let's Encrypt/ZeroSSL certificates, handles HTTP/1.1 WebSocket upgrades, sets `X-Forwarded-Proto: https`, and streams responses unbuffered—requiring just **3 lines**:

```caddyfile
vpn.example.com {
	reverse_proxy 127.0.0.1:15662
}
```

### 3.2 Native Nginx (`nginx.conf`)

Define `$connection_upgrade` in `http {}` so regular streaming HTTP endpoints (`/api/v1/*`, `/admin/`) and WebSocket relay upgrades (`/relay`) work seamlessly on the same `location /`:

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

        # Required for WebSocket (/relay) upgrade
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;

        # Client metadata & HTTPS scheme (required for /admin/)
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        # Long-lived control stream & relay timeout (server already sends X-Accel-Buffering: no)
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }
}
```

### 3.3 Web UI Panels: Nginx Proxy Manager (NPM) / Lucky / 1Panel / Baota

When creating a proxy host in a GUI panel, fill in the fields as follows:

| UI Field | Value / Setting |
| --- | --- |
| **Domain / Frontend URL** | `https://vpn.example.com` (port `443`, enable auto SSL certificate & Force SSL / HTTP→HTTPS redirect) |
| **Forward / Backend Target** | `http://127.0.0.1:15662` |
| **WebSocket Support** | **Enabled** (check **Websockets Support** in NPM; toggle WebSocket on in 1Panel / Baota; enabled by default in Lucky) |
| **Forwarded Headers** | Preserve `Host` and `X-Forwarded-Proto: https` (included automatically by these panels on HTTPS sites) |
| **Buffering & Read Timeout** | No manual buffering tweak needed; optionally raise `proxy_read_timeout` to `3600s` (leaving the default also works) |

> **Streaming & timeout notes**:
> - `acktier-server` automatically emits `X-Accel-Buffering: no` on control streams, disabling Nginx/OpenResty response buffering out of the box.
> - Setting `proxy_read_timeout 3600s` reduces idle stream cycling, though keeping a panel's default (e.g. `60s`) is completely safe—`acktierd` reconnects silently without clearing data-plane state.

### 3.4 Traefik, Apache & Cloudflare Tunnel Notes

- **Traefik** (template: [`deploy/reverse-proxy/traefik-dynamic.yml`](../deploy/reverse-proxy/traefik-dynamic.yml)): Point the HTTP service URL to `http://acktier-server:15662` and attach a TLS `certresolver` to the router (`Host(\`vpn.example.com\`)`). Traefik forwards WebSockets and `X-Forwarded-Proto: https` automatically.
- **Apache `httpd`** (template: [`deploy/reverse-proxy/apache-vhost.conf`](../deploy/reverse-proxy/apache-vhost.conf)): Enable `mod_proxy`, `mod_proxy_http`, `mod_proxy_wstunnel`, and `mod_headers`, set `RequestHeader set X-Forwarded-Proto "https"`, and forward WebSocket upgrades on `/relay` (`ProxyPass /relay ws://127.0.0.1:15662/relay` or `upgrade=websocket` on Apache 2.4.47+).
- **Cloudflare Tunnel / CDN**: Ensure **WebSockets** are enabled for the zone (or configure `cfTunnelToken` directly in `server.json`). Because Cloudflare Tunnel does not forward raw UDP ports, pass `-stun= -stun-alt=` (or `"stun": "", "stunAlt": ""`) on origins without a direct public IP; nodes will automatically use public STUN for hole punching and fall back to WebSocket `/relay` over `https://vpn.example.com` when direct UDP is unavailable.

---

## 4. Connecting Clients & Opening the Console

Because your reverse proxy serves a publicly trusted CA certificate on standard port `443`, clients need **neither a port suffix nor `-tls-ca`**:

1. **Open the Web admin console**:
   Visit `https://vpn.example.com/admin/` (in single-port mode), sign in with the initial password from `server-credentials.json`, and create an enrollment key.
2. **Connect nodes**:
   ```sh
   # Initial join request
   sudo acktierd up --server https://vpn.example.com --auth-key "<ENROLLMENT_KEY>"

   # After Owner approval & policy publication (or set as -server in systemd)
   sudo acktierd up --server https://vpn.example.com
   ```

---

## 5. Quick Troubleshooting

- **`/admin/` rejects requests or complains HTTPS is required**: Verify the proxy sends `X-Forwarded-Proto: https` and that its source IP matches `-trusted-proxies` (`loopback` on the same host, `private` across a Docker bridge).
- **Nodes appear online in `/admin/` but center relay (`/relay`) fails**: Enable **WebSocket support** (`Upgrade` and `Connection` headers) on the reverse proxy.
- **`acktierd netcheck` reports self-hosted STUN timeout**: Open `3478/UDP` and `3479/UDP` in your cloud firewall and ensure `-stun-public-host` is set to the VPS's real public IP rather than a CDN-proxied hostname.
