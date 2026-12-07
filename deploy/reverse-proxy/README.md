# AckTier Reverse Proxy Quick Reference (反向代理配置速查)

When deploying `acktier-server` behind an HTTPS reverse proxy or CDN, enable single-port reverse proxy mode (see [`../config/server.example.json`](../config/server.example.json)):

```bash
acktier-server \
  -listen 127.0.0.1:15662 \
  -admin-listen same \
  -trusted-proxies loopback,private \
  -public-url https://vpn.example.com \
  -stun-public-host <YOUR_VPS_PUBLIC_IP>
```

> **Docker note / 容器注意**: Inside a Docker bridge network (e.g. [`../docker/docker-compose.server.yml`](../docker/docker-compose.server.yml)), bind `-listen 0.0.0.0:15662` inside the container and publish only `127.0.0.1:15662:15662/tcp` on the host.

---

## Platform & Panel Mapping (主流反代与面板对照表)

| Reverse Proxy / Panel (平台 / 面板) | Template / Entry (参考模板) | Key Proxy Requirements (核心配置要点) | Required `acktier-server` Settings (`acktier-server` 必配项) |
| :--- | :--- | :--- | :--- |
| **Nginx / OpenResty** | [`nginx.conf`](./nginx.conf) | Enable WebSocket upgrade on `= /relay`; set `proxy_buffering off` and `proxy_read_timeout 3600s` on `= /api/v1/node/map/stream`; pass `X-Forwarded-Proto $scheme` & `X-Forwarded-For`. | `adminListen: "same"`, `trustedProxies: ["loopback", "private"]`, `publicUrl: "https://..."`, `stunPublicHost: "<VPS_IP>"` |
| **1Panel / 宝塔面板 (BT Panel)** | [`nginx.conf`](./nginx.conf) | 创建反向代理指向 `http://127.0.0.1:15662`；开启 **WebSocket 支持**；在站点配置文件中添加 `/relay` 与 `/api/v1/node/map/stream` 的 `proxy_buffering off; proxy_cache off; proxy_read_timeout 3600s;`（防面板缓存截断 NDJSON 长流）。 | 同 Nginx（若反代在 1Panel OpenResty 容器内，后端填宿主机 `127.0.0.1:15662` 或同一 Docker 网络容器名，`trustedProxies` 含 `"private"`） |
| **Caddy v2** | [`Caddyfile`](./Caddyfile) / [`docker-compose.caddy.yml`](../docker/docker-compose.caddy.yml) | Zero extra tuning needed: `reverse_proxy 127.0.0.1:15662` automatically forwards `X-Forwarded-*`, upgrades `/relay` WebSockets, and flushes NDJSON streams. | `adminListen: "same"`, `trustedProxies: ["loopback", "private"]`, `publicUrl: "https://..."`, `stunPublicHost: "<VPS_IP>"` |
| **Lucky** | Web UI Rule (无需外部模板) | 添加 **Web 服务规则** → 子规则类型选 **反向代理**：前端监听 `443` 开启 TLS，后端地址填 `http://127.0.0.1:15662`。Lucky 默认自动透传 `X-Forwarded-Proto` / `X-Real-IP`、支持 WebSocket 且不缓冲流式响应。 | `listen: "127.0.0.1:15662"`, `adminListen: "same"`, `trustedProxies: ["loopback", "private"]`, `publicUrl: "https://..."`（若用非 443 端口如 `:8443` 需带上端口） |
| **Nginx Proxy Manager (NPM)** | Web UI + Custom Snippet | **Details**: Scheme `http`, Forward Host/IP `host.docker.internal` (or container name) `:15662`, **Websockets Support: ON**.<br>**SSL**: Force SSL + HTTP/2.<br>**Advanced**: `proxy_buffering off; proxy_cache off; proxy_read_timeout 3600s; proxy_send_timeout 3600s;` | `listen: "0.0.0.0:15662"` (Docker), `adminListen: "same"`, `trustedProxies: ["loopback", "private"]`, `publicUrl: "https://..."`, `stunPublicHost: "<VPS_IP>"` |
| **Traefik v3** | [`traefik-dynamic.yml`](./traefik-dynamic.yml) | Set `responseForwarding.flushInterval: 10ms` and `responseHeaderTimeout: 0s`; set static entrypoint `respondingTimeouts.readTimeout: 0s` so long-lived streams are not dropped at 60s. | `adminListen: "same"`, `trustedProxies: ["loopback", "private"]`, `publicUrl: "https://..."`, `stunPublicHost: "<VPS_IP>"` |
| **Apache 2.4** | [`apache-vhost.conf`](./apache-vhost.conf) | Enable `mod_proxy`, `mod_proxy_http`, `mod_proxy_wstunnel`, `mod_rewrite`, `mod_headers`; set `RequestHeader set X-Forwarded-Proto "https"`, route `/relay` via `ws://`, and set `flushpackets=on`. | `adminListen: "same"`, `trustedProxies: ["loopback", "private"]`, `publicUrl: "https://..."`, `stunPublicHost: "<VPS_IP>"` |
| **Cloudflare CDN / Tunnel** | Built-in `-cf-tunnel-token` or Upstream Proxy | **SSL/TLS**: **Full (Strict)** (when proxying to origin HTTPS) or Cloudflare Tunnel (`cloudflared` -> `http://127.0.0.1:15662`).<br>**Network**: **WebSockets ON**.<br>**UDP STUN**: Cloudflare HTTP proxy/tunnel does **not** carry UDP `3478/3479`. | Set `publicUrl: "https://vpn.example.com"`; either set `stunPublicHost` to a direct unproxied VPS IP (grey-cloud DNS / raw IP with `3478,3479/udp` open) **or** disable center STUN (`stun: ""`, `stunAlt: ""`) so clients use the public STUN pool. |

---

## Critical Endpoints Checklist (反代自检清单)

1. **`GET /healthz`**: Health check endpoint; returns `200 OK` JSON (`{"ok":true,...}`).
2. **`GET /relay`**: Node signaling & encrypted data relay fallback; requires HTTP/1.1 `Upgrade: websocket` (`101 Switching Protocols`) and long idle read/write timeouts (`>= 3600s`).
3. **`GET /api/v1/node/map/stream`**: Long-lived NDJSON control stream; **must disable response buffering & caching** (`proxy_buffering off`) so topology and key updates arrive in real time.
4. **`/admin/`**: Center Web management console; requires `X-Forwarded-Proto: https` from an IP matched by `trustedProxies` (otherwise `acktier-server` blocks remote plaintext session access with `403 Forbidden`).
