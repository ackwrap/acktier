# AckTier OpenWrt (`luci-app-acktier`)

Modern **LuCI Shell (Shadow DOM) + Vue 3 Cyber-Mesh Cockpit** for running `acktierd` on OpenWrt routers.
All components and dependencies are licensed under **Apache-2.0 / MIT** (zero GPL contagion).

## Architecture

```text
apps/openwrt/
├── frontend/                           # Vue 3 + Vite 8 Cyber-Mesh Cockpit UI
│   ├── src/components/
│   │   ├── MeshTopologyCanvas.vue      # Animated holographic radar + multi-hop arc beams + Ping laser
│   │   ├── PeerMatrixTable.vue         # Responsive semantic peer table + Dijkstra hop chains
│   │   ├── NetCheckLab.vue             # NAT / STUN / UPnP diagnostics + MagicDNS lookup
│   │   ├── ConfigStudio.vue            # UCI + procd + 4-transport + nftables forwarding studio
│   │   ├── LogConsole.vue              # Color-coded live logread console
│   │   └── OverviewKpiRow.vue          # Overview telemetry and sparklines
│   └── src/api/bridge.js               # Dual-mode bridge (OpenWrt ubus / local live simulation)
└── luci-app-acktier/                   # OpenWrt LuCI package root
    ├── Makefile                        # OpenWrt SDK/feed package definition
    ├── root/etc/config/acktier         # UCI defaults
    ├── root/etc/init.d/acktier         # procd daemon manager + nftables forward/masquerade
    ├── root/usr/libexec/rpcd/acktier   # ubus -> loopback LocalAPI bearer-token bridge
    ├── root/usr/share/luci/menu.d/     # LuCI menu registration (Services -> AckTier Mesh)
    ├── root/usr/share/rpcd/acl.d/      # LuCI ubus/uci ACL
    └── htdocs/luci-static/resources/
        ├── view/acktier/index.js       # Shadow DOM LuCI shell view
        └── acktier/                    # Compiled assets and manifest.json (built by Vite)
```

## Why `rpcd/ubus` Bridge?

`acktierd`'s LocalAPI (`127.0.0.1:41920`) strictly rejects browser requests carrying `Origin` or `Sec-Fetch-Site` headers and requires an owner-only Bearer token file. Routing through OpenWrt's `rpcd` (`/usr/libexec/rpcd/acktier`):

1. Reuses LuCI's native session authentication & ACLs without opening any extra port.
2. Reads the `0600` LocalAPI token file on the router and queries `127.0.0.1:41920` server-side.
3. Manages `procd` (`/etc/init.d/acktier`), UCI (`/etc/config/acktier`), `owner-trust.json`, and `logread`.

## Local Preview (Interactive Simulation Mode)

```bash
cd apps/openwrt/frontend
npm install
npm run dev
```

Open `http://127.0.0.1:5178` to preview the full animated Cyber-Mesh Cockpit with simulated live peers, multi-hop radar, Ping probes, NetCheck, MagicDNS, UCI studio, and logs.

## Build for OpenWrt Router

1. Build the LuCI static bundle and its asset manifest:

```bash
cd apps/openwrt/frontend
npm run build
```

2. Cross-compile `acktierd` for your OpenWrt architecture (example: ARM64):

```bash
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o acktierd ./cmd/acktierd
```

3. Deploy `acktierd` to `/usr/bin/acktierd` (`chmod +x`), copy `luci-app-acktier/root/*` to `/` and `luci-app-acktier/htdocs/*` to `/www/`, ensure `/etc/init.d/acktier` and `/usr/libexec/rpcd/acktier` are executable (`chmod +x`), then restart `rpcd`:

```sh
/etc/init.d/rpcd restart
```
