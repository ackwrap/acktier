<div align="center">
  <img src="web/shared/public/acktier-icon.svg" alt="AckTier" width="84" />

  # AckTier

  *Owner-Signed Zero-Trust Overlay Mesh Network — Adaptive 4-Protocol Direct (`UDP` · `TCP` · `Hysteria 2` · `AnyTLS`), Multi-Hop Peer Mesh, Full-Platform Clients & Embeddable Go SDK.*

  [![CI](https://github.com/ackwrap/acktier/actions/workflows/ci.yml/badge.svg?branch=devel)](https://github.com/ackwrap/acktier/actions/workflows/ci.yml)
  [![Docker GHCR](https://img.shields.io/badge/Docker-GHCR-2496ED?logo=docker&logoColor=white)](https://github.com/ackwrap/acktier/pkgs/container/acktier-server)
  [![Release](https://img.shields.io/github/v/release/ackwrap/acktier?include_prereleases&label=release&color=0d9488)](https://github.com/ackwrap/acktier/releases)
  [![Go 1.27+](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](https://go.dev/)
  [![Platforms](https://img.shields.io/badge/Platforms-Linux%20%7C%20Windows%20%7C%20macOS%20%7C%20Android%20%7C%20iOS%20%7C%20OpenWrt%20%7C%20Docker-3b73e0)](#platform-matrix)

  **English** | **[简体中文](README_ZH.md)**

  [Screenshots](#screenshots) · [Highlights](#highlights) · [Platform Matrix](#platform-matrix) · [Quick Start](#quick-start) · [Docker & Reverse Proxy](#docker--reverse-proxy) · [Go SDK](#go-sdk) · [Documentation](#documentation)
</div>

---

## Screenshots

AckTier delivers a unified zero-trust mesh experience across every environment — from cloud coordinators and desktop workstations to mobile devices, OpenWrt home gateways, headless containers, and embedded Go services.

### 1. Center Web Admin Console (`acktier-server` `/admin/`)

Dual ownership architecture (**Center-Managed** signing or strictly read-only **Trusted-Node** mode), live mesh topology & link quality telemetry, multi-tenant views, join-request verification, visual ACL policy studio with diff & release history, and instant **English / 简体中文** switching.

| Overview & Live Mesh Topology | Visual ACL & Policy Studio |
| :---: | :---: |
| <img src="docs/images/center-web-overview.png" alt="AckTier Center Web Console — Overview & Mesh Topology" width="100%" /> | <img src="docs/images/center-web-policy.png" alt="AckTier Center Web Console — Visual ACL & Policy Studio" width="100%" /> |

### 2. Desktop App — Windows, macOS & Linux ([`apps/acktier`](apps/acktier/))

Native Flutter desktop client with system tray integration, one-click connect, three-tier **Exit Protection** leak guard (Windows WFP + NRPT, macOS per-service DNS backup & crash-safe recovery, Linux `nftables` + `systemd-resolved`), per-peer transport pinning, and a built-in Trusted-Node policy studio.

<p align="center">
  <img src="docs/images/desktop-app.png" alt="AckTier Desktop Client for Windows, macOS, and Linux" width="96%" />
</p>

### 3. Mobile App — iOS & Android ([`apps/acktier`](apps/acktier/))

Native `NetworkExtension` (iOS) and `VpnService` (Android) tunnel integration with zero-drop roaming handoff across Wi-Fi and 5G cellular transitions, QR / invite-code enrollment, one-tap exit-node switching, and live peer latency & transport telemetry.

<p align="center">
  <img src="docs/images/mobile-app.png" alt="AckTier Mobile Client for iOS and Android" width="92%" />
</p>

### 4. OpenWrt Router — LuCI Cockpit (`luci-app-acktier`)

Native `x86_64` and `aarch64` `.ipk` packages (`acktierd` + `luci-app-acktier`) delivering zero-config LAN-to-LAN site-to-site subnet routing, automatic Linux `nftables` kernel forwarding offload, SOCKS5 / `sub2proxy` exit upstream chaining, and router-hosted Trusted-Node signing.

<p align="center">
  <img src="docs/images/openwrt-luci.png" alt="AckTier OpenWrt LuCI Router Cockpit" width="96%" />
</p>

### 5. Unified CLI & Headless Server / Container Daemon (`acktierd`)

A single static Go binary combining the node daemon (`-tun os` or rootless `-tun memory`), declarative JSON/JSONC configuration (`-config`), rich live diagnostics (`status`, `mesh`, `netcheck`, `ping`, `dns`), decentralized serverless P2P mode (`acktierd p2p`), and offline / trusted-node signing.

<p align="center">
  <img src="docs/images/cli-terminal.svg" alt="AckTier Unified CLI and Headless Daemon" width="96%" />
</p>

---

## Highlights

- **Owner-Signed Zero-Trust Policy (`Ed25519`)** — Choose convenient **Center-Managed** signing or zero-trust **Trusted-Node** mode where one paired device signs policy and the center remains untrusted for authorization. Every node pins the owner public key and enforces monotonic anti-rollback checks locally.
- **1-RTT E2EE & Adaptive 4-Protocol Direct** — The forward-secret X25519 handshake selects AES-256-GCM or ChaCha20-Poly1305 for the peer session. Native **`UDP`**, **`TCP`**, **`Hysteria 2`** (QUIC/UDP), and **`AnyTLS`** (TLS/TCP) share the same data-plane encryption and replay protection. HY2 peers negotiate QUIC datagrams for IP traffic.
- **High-Success NAT Traversal & Roaming** — Dual-port STUN NAT classification, L2 LAN discovery, UPnP / NAT-PMP port mapping, coordinated `CallMeMaybe` hole punching, and symmetric-NAT port prediction keep connections direct across carrier shifts.
- **Loss-Aware Multi-Hop Peer Mesh & Relay Fallback** — When direct paths are blocked, nodes compute up to 4-hop authenticated Dijkstra peer-relay routes weighted by RTT, loss, and jitter before falling back to center WebSocket `/relay` (supports signaling-only centers via `-disable-relay-data` and serverless `acktierd p2p`).
- **Subnet Routing, Exit Nodes & Leak Protection** — Built-in gVisor userspace gateway paired with automatic Linux `nftables` kernel forwarding, MagicDNS (`*.ack.internal`), SOCKS5 / `sub2proxy` exit upstream chaining, and OS-native kill-switch / DNS leak guards.
- **Two Static Binaries, JSONC Config & Go SDK** — Zero external runtime dependencies (`acktier-server` + `acktierd`), strict JSON/JSONC config files with CLI flag overrides, multi-arch GHCR images, and rootless in-process networking via `pkg/acknet`.

```mermaid
flowchart LR
  Owner["Owner Ed25519 Key (Center-Managed or Trusted-Node)"] -->|"Signed NetMap & ACL"| Center["acktier-server (Control · Dual STUN · /admin/)"]
  Proxy["Reverse Proxy :443 or Built-in ACME TLS"] <--> Center
  Center -->|"Verified Snapshot & Endpoint Hints"| NodeA["Node A (Desktop · Mobile · OpenWrt · CLI · SDK)"]
  Center -->|"Verified Snapshot & Endpoint Hints"| NodeB["Node B (Peer · Subnet Router · Exit Node)"]
  NodeA <-->|"1. Adaptive 4-Protocol Direct (UDP · HY2 · TCP · AnyTLS)"| NodeB
  NodeA <-->|"2. Authenticated Peer Mesh (<= 4 Hops)"| Mesh["Intermediate Mesh Peers"]
  Mesh <--> NodeB
  NodeA -.->|"3. Encrypted WebSocket Fallback (/relay)"| Center
  Center -.-> NodeB
```

---

## Platform Matrix

| Platform | Artifact / Image | Networking & Forwarding | Highlights |
| :--- | :--- | :--- | :--- |
| **Center Server** | `acktier-server` · `ghcr.io/ackwrap/acktier-server` | HTTPS control stream, WebSocket `/relay`, dual-port UDP STUN | Embedded `/admin/` Web console, SQLite store, built-in IP/domain ACME, zero-downtime TLS hot-reload, reverse-proxy ready |
| **Linux** (`amd64`, `arm64`, `386`) | `acktierd` · `acktier-desktop` | Kernel `/dev/net/tun` + native `nftables` offload, or `-tun memory` | `systemd` service, `nftables` + `systemd-resolved` exit leak guard, headless daemon & desktop GUI |
| **Windows** (`amd64`, `arm64`, `386`) | `acktierd.exe` (+ `wintun.dll`) · `acktier-desktop` | Bundled official Wintun adapter + userspace gateway, or `-tun memory` | WFP firewall kill-switch + NRPT DNS leak guard, system tray GUI, Windows service integration |
| **macOS** (`arm64`, `amd64`) | `acktier-desktop` (`.app`) · `acktierd` | System `utunN` interface + userspace gateway, or `-tun memory` | Per-service DNS backup & crash-safe restore, desktop & menu-bar control, Trusted-Node studio |
| **Android & iOS** | [`apps/acktier`](apps/acktier/) mobile app | Android `VpnService` · iOS `NetworkExtension` tunnel | Zero-drop Wi-Fi / 5G roaming, QR & invite-code enrollment, exit-node switcher, live peer telemetry |
| **OpenWrt Router** (`x86_64`, `aarch64`) | `acktierd` + `luci-app-acktier` (`.ipk`) | Kernel TUN + native OpenWrt `nftables` (`fw4`) LAN forwarding | Zero-config LAN-to-LAN subnet routing, SOCKS5 / `sub2proxy` exit chaining, router Trusted-Node signing |
| **Docker Client / Gateway** | `ghcr.io/ackwrap/acktierd` (`amd64`, `arm64`) | `CAP_NET_ADMIN` + `/dev/net/tun` (`iproute2`/`nftables`) or `-tun memory` | Auto-loads `/etc/acktier/client.json` (JSON/JSONC), turnkey Compose subnet router & exit gateway |
| **Go Applications (SDK)** | `pkg/acknet` · `pkg/client` | Rootless in-process userspace TCP/UDP stack (`TUNCustom`) | `Listen`, `Dial`, `ListenPacket`, `HTTPClient`, `ListenSOCKS5`, `DaemonClient`, and `AdminClient` |

Prebuilt center and client archives (with `SHA256SUMS.txt`) are published on **[GitHub Releases](https://github.com/ackwrap/acktier/releases)**.

---

## Quick Start

### Docker & Reverse Proxy

Official multi-arch (`linux/amd64`, `linux/arm64`) images auto-load `/etc/acktier/server.json` and `/etc/acktier/client.json` (standard JSON or JSONC with `//` and `/* */` comments; explicit CLI flags override file settings):

```sh
# 1. Start the Center Server (behind a host reverse proxy on loopback + direct UDP STUN)
docker run -d --name acktier-server --restart unless-stopped \
  -p 127.0.0.1:15662:15662/tcp -p 3478:3478/udp -p 3479:3479/udp \
  -v /opt/acktier/server.json:/etc/acktier/server.json:ro \
  -v acktier-server-data:/data \
  ghcr.io/ackwrap/acktier-server:latest

# 2. Start a Client / Subnet Router / Exit-Node Container (use -tun memory when unprivileged)
docker run -d --name acktierd --restart unless-stopped \
  --cap-add NET_ADMIN --device /dev/net/tun:/dev/net/tun --sysctl net.ipv4.ip_forward=1 \
  -v /opt/acktier/client.json:/etc/acktier/client.json:ro \
  -v acktier-client-data:/var/lib/acktier \
  ghcr.io/ackwrap/acktierd:latest
```

Ready-to-use templates:
- **Docker Compose**: [`deploy/docker/docker-compose.caddy.yml`](deploy/docker/docker-compose.caddy.yml) (1-command Center + Caddy automatic HTTPS), [`docker-compose.server.yml`](deploy/docker/docker-compose.server.yml), [`docker-compose.client.yml`](deploy/docker/docker-compose.client.yml)
- **JSONC Configs**: [`deploy/config/server.example.json`](deploy/config/server.example.json), [`server-acme-ip.example.json`](deploy/config/server-acme-ip.example.json), [`client.example.json`](deploy/config/client.example.json)
- **Reverse Proxies**: [`deploy/reverse-proxy/`](deploy/reverse-proxy/README.md) (`Caddyfile`, `nginx.conf`, `traefik-dynamic.yml`, `apache-vhost.conf`, plus **1Panel / Baota / Lucky** guides in [`docs/REVERSE_PROXY.md`](docs/REVERSE_PROXY.md))

### Pure Public IP (Built-in ACME) vs. Domain Reverse Proxy

```sh
# Option A — Pure Public IP (No Domain Needed): built-in Let's Encrypt shortlived IP ACME
# Requires public 80/TCP or 443/TCP for renewal; TCP & UDP share ports 15662/15663.
acktier-server -listen :15662 -admin-listen 127.0.0.1:15663 \
  -stun :15662 -stun-alt :15663 -acme-hosts 203.0.113.10 -managed-owner

# Option B — Domain Reverse Proxy (:443 via Caddy / Nginx / Traefik / 1Panel / Lucky)
# Shares one loopback port (-admin-listen same) and advertises clean https:// URLs.
acktier-server -listen 127.0.0.1:15662 -admin-listen same \
  -trusted-proxies loopback -public-url https://vpn.example.com \
  -stun :3478 -stun-alt :3479 -managed-owner
```

> **Tip**: External `-tls-cert` / `-tls-key` files hot-reload automatically with zero connection drops. When `80`/`443` cannot be opened on an IP-only host, issue a private CA IP cert and pass `-tls-ca` on nodes — see [`docs/TLS_AND_ACME.md`](docs/TLS_AND_ACME.md).

### Local Source Build & Web Console Mock Preview

```sh
# Build both static binaries (requires Go 1.27.4+; local multi-target Docker build: Dockerfile)
go build -o bin/ ./cmd/...

# Run a local center (initial admin password is written to ./data/server-credentials.json)
./bin/acktier-server -listen 127.0.0.1:8080 -admin-listen 127.0.0.1:8081 -stun= -stun-alt= -managed-owner

# Run an unprivileged in-memory node in a second terminal and submit a join request
./bin/acktierd -state ./data/node1.json -tun memory -upnp=false -lan-discovery=false \
  -udp 127.0.0.1:0 -tcp= -hy2= -anytls=
./bin/acktierd up --server http://127.0.0.1:8080 --auth-key "<PRE_AUTH_KEY>"
```

**Zero-dependency Web Console preview** (Node.js 22+, no Go server or `npm install` needed):

```sh
node scripts/center-mock.mjs   # Open http://127.0.0.1:18081/admin/
```

Supports `--scenario empty|expired|setup|login` (demo password: `mock-preview`) and `--port <PORT>`. If editing Vue views in [`web/admin/`](web/admin/), rebuild embedded assets with `npm run build --prefix web/admin` before committing.

---

## Go SDK

Embed an unprivileged, userspace encrypted overlay node directly inside any Go binary with `github.com/ackwrap/acktier/pkg/acknet` — no `root`, Wintun driver, or host routing table changes required:

```go
srv := &acknet.Server{
	Hostname: "order-api", ControlURL: "https://vpn.example.com",
	AuthKey: os.Getenv("ACKTIER_AUTHKEY"), StateDir: "./data/order-api",
	OwnerTrustFile: "./trust.json", RequireOwner: true,
}
defer srv.Close()

ln, err := srv.Listen("tcp", ":8080")                                  // Serve HTTP/gRPC on the overlay
resp, err := srv.HTTPClient().Get("http://db.ack.internal:8080/ready") // Dial peers via MagicDNS
conn, err := srv.Dial(ctx, "tcp", "192.168.50.10:5432")                // Reach routed private subnets
socksLn, err := srv.ListenSOCKS5("127.0.0.1:1080")                     // Expose a local SOCKS5 gateway
```

Need full node lifecycle embedding, local daemon automation (`DaemonClient`), or programmatic center administration (`AdminClient`)? Use `pkg/client` — see the **[Go SDK Guide](docs/SDK_GUIDE.md)**.

---

## Documentation

| Guide | English | 简体中文 |
| :--- | :--- | :--- |
| **Complete Usage & Deployment Guide** | [`docs/USER_GUIDE.md`](docs/USER_GUIDE.md) | [`docs/USER_GUIDE_ZH.md`](docs/USER_GUIDE_ZH.md) |
| **Docker & JSON/JSONC Configuration** | [`docs/DOCKER_AND_CONFIG.md`](docs/DOCKER_AND_CONFIG.md) | [`docs/DOCKER_AND_CONFIG_ZH.md`](docs/DOCKER_AND_CONFIG_ZH.md) |
| **Reverse Proxy (`:443` Caddy / Nginx / Panels)** | [`docs/REVERSE_PROXY.md`](docs/REVERSE_PROXY.md) | [`docs/REVERSE_PROXY_ZH.md`](docs/REVERSE_PROXY_ZH.md) |
| **Installation & Day-2 Operations** | [`docs/INSTALL.md`](docs/INSTALL.md) | [`docs/README.md`](docs/README.md)（中文专题文档目录） |
| **Center TLS, Private CA & Built-in IP ACME** | [`docs/TLS_AND_ACME.md`](docs/TLS_AND_ACME.md) | [`docs/guide/center/tls-acme.md`](docs/guide/center/tls-acme.md) |
| **Owner Control, Trusted-Node & Backups** | [`docs/OWNER_CONTROL.md`](docs/OWNER_CONTROL.md) | [`docs/guide/center/signing-modes.md`](docs/guide/center/signing-modes.md) |
| **Serverless P2P & Anti-Overload Architecture** | — | [`docs/NO_VPS_ARCHITECTURE.md`](docs/NO_VPS_ARCHITECTURE.md) |
| **Embeddable Go SDK (`pkg/acknet` & `pkg/client`)** | [`docs/SDK_GUIDE.md`](docs/SDK_GUIDE.md) | [`docs/guide/sdk/acknet.md`](docs/guide/sdk/acknet.md) |
| **Capabilities, Failover & Architecture Plan** | [`docs/CAPABILITIES.md`](docs/CAPABILITIES.md) · [`docs/PROJECT_PLAN.md`](docs/PROJECT_PLAN.md) | [`docs/guide/architecture.md`](docs/guide/architecture.md) |

### Operational Security & Release Notes

- **Transport & Console Security**: Always use verified TLS outside loopback (`/admin/` requires HTTPS or loopback HTTP; reserve `-insecure-http` and `-insecure-remote-api` strictly for isolated testing). Keep state files, SQLite (`./data/center/server.sqlite`), and credentials in protected directories.
- **Leases, Revocations & ACLs**: Silent control streams reconnect after `1m` without dropping active tunnels; nodes retain their signed lease for up to `4h` by default (`-control-lease-ttl`, capped by signature expiry), while received signed revocations take effect immediately. `autogroup:internet` excludes overlay, RFC1918, approved subnet, and documentation/benchmark ranges (add explicit rules like `198.18.0.10:443` for fake-IP/test ranges).
- **Version Coordination & Releases**: Authenticated peer-relay framing requires matching versions across participating nodes — coordinate center and node upgrades. To cut a release, commit `.github/release-notes/vX.Y.Z.md` to `main`, then push an annotated tag (`git tag -a vX.Y.Z FETCH_HEAD -m "AckTier vX.Y.Z" && git push origin refs/tags/vX.Y.Z`; `-rc.1` suffixes create prereleases with `SHA256SUMS.txt`).
