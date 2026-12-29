# AckTier Complete Usage & Deployment Guide (English)

> 简体中文版：[AckTier 完整使用与部署指南（中文）](USER_GUIDE_ZH.md) | Companion guides: [Docker & JSON Config Guide](DOCKER_AND_CONFIG.md) | [Reverse Proxy Guide](REVERSE_PROXY.md)

**AckTier** is a cross-platform overlay mesh network written in Go. The center handles coordination, STUN, and relaying. By default the center signs policy; in trusted-node mode only one online node signs policy and the center Web console is read-only. Every device verifies signatures locally.

---

## 1. Components & Roles

AckTier ships as just two standalone static binaries with no external runtime dependencies:

| Binary | Role | Deployed on | Responsibilities |
| --- | --- | --- | --- |
| `acktier-server` | Center server | Public or private VPS | Node HTTPS control plane, center relay, dual-port STUN, embedded Web console `/admin/` |
| `acktierd` | Node daemon and CLI | Participating devices | Runs the overlay node and provides diagnostics, local control, and trusted-node administration. |

### Obtain the Binaries or Docker Images

- **Option A (Recommended): Prebuilt packages**
  - Download matching archives from [GitHub Releases](https://github.com/ackwrap/acktier/releases):
    - Center bundle: `acktier-center-<version>-<os>-<arch>` (`acktier-server`, `acktierd`)
    - Client bundle: `acktier-client-<version>-<os>-<arch>` (`acktierd`; Windows bundles include the matching `wintun.dll`)
  - Verify checksums against `SHA256SUMS.txt` before extracting.
- **Option B: Official GHCR multi-arch Docker images** (`linux/amd64`, `linux/arm64`):
  - Pure center server: `ghcr.io/ackwrap/acktier-server:latest` (or local `docker build --target server -t acktier-server:local .`)
  - Client / router & CLI: `ghcr.io/ackwrap/acktierd:latest` (includes `iproute2`/`iptables`/`nftables`, or local `docker build --target client -t acktierd:local .`)
  - Full Compose stacks and config schema: [Docker Deployment & JSON/JSONC Configuration Guide](DOCKER_AND_CONFIG.md).
- **Option C: Build from source** (requires Go 1.27.4+):
  ```sh
  go build -trimpath -ldflags='-s -w' -o bin/ ./cmd/...
  ```

---

## 2. Port Planning & Firewall Recommendations (`15662` Example)

Because OS kernels keep **TCP and UDP port spaces independent**, the center's UDP STUN listeners can reuse the same port numbers as the TCP control and admin listeners—cutting the required firewall rules in half.

The examples below use **`15662`** (primary service port) and **`15663`** (admin / secondary STUN port) as suggested non-privileged ports. You may substitute any other available high ports.

### 2.1 Center Server (`acktier-server`) Ports

| Suggested Port | Protocol | Purpose | Flag | Firewall Guidance |
| --- | --- | --- | --- | --- |
| **`15662`** | **TCP** | Node HTTPS control plane + center TLS relay | `-listen :15662` | Allow from participating nodes (`0.0.0.0/0`, plus `::/0` for IPv6) |
| **`15662`** | **UDP** | Primary STUN (public endpoint discovery & hole punching) | `-stun :15662` | Same as above (shares port with node TCP) |
| **`15663`** | **TCP** | Web admin console `/admin/` (HTTPS) | `-admin-listen 127.0.0.1:15663` or `:15663` | **Recommended**: bind `127.0.0.1:15663` (no public port) and access via SSH tunnel. If exposed publicly, restrict to admin IPs |
| **`15663`** | **UDP** | Secondary STUN (Cone vs. Symmetric NAT classification) | `-stun-alt :15663` | Allow from participating nodes (shares port with admin TCP) |

- **Minimal firewall footprint**: Only **`15662` (TCP + UDP)** and **`15663` (UDP, plus TCP if admin is exposed directly)** are required.
- **Dual-stack note**: On Linux, binding `:15662` (or `0.0.0.0:15662`) listens on dual-stack IPv4 + IPv6 automatically. Allow `::/0` in your cloud firewall if you want IPv6 access.

### 2.2 Optional Public Node / Peer-Relay (`acktierd`) Ports

If a public server also runs `acktierd` as a direct peer or Peer Mesh stepping stone, all four data-plane transports can likewise share **2 port numbers**:

| Suggested Port | Protocol | Purpose | Flags |
| --- | --- | --- | --- |
| **`15664`** | **TCP + UDP** | Standard direct TCP + direct UDP (with hole punching) | `-tcp :15664 -udp :15664` |
| **`15665`** | **TCP + UDP** | AnyTLS (TLS/TCP) + Hysteria 2 (QUIC/UDP) | `-anytls :15665 -hy2 :15665` |

---

## 3. Choosing a Center TLS Strategy

Non-loopback center listeners require TLS (remote Web console access always requires HTTPS). Choose the option that fits your environment:

| Option | Best for | Requires ports `80`/`443`? | Nodes need `-tls-ca`? | Recommendation |
| --- | --- | --- | --- | --- |
| **Option 1: Reverse proxy on `:443`** (`-trusted-proxies` + `-public-url`) | Domain deployments behind Caddy, Nginx, NPM, Traefik, Lucky, 1Panel, or Baota | Shares `:443` via proxy | **No** (no port suffix either) | **Recommended for domains** (see [Reverse Proxy Guide](REVERSE_PROXY.md)) |
| **Option 2: Domain cert / External PEM files** (`-tls-cert` + `-tls-key`) | Domain deployments (`acme.sh`, `certbot`, cloud CA) or existing enterprise PKI | No (center only needs e.g. `15662`) | No for public CA; Yes for private CA | **Primary standalone-port choice** |
| **Option 3: Private CA IP certificate** (`-tls-cert` + `-tls-key`) | IP-only deployments without a domain or where `80`/`443` cannot be opened | **No** | Yes (distribute `ca.crt`) | **Reliable IP-only choice without `80`/`443`** |
| **Option 4: Built-in ACME** (`-acme-hosts`) | Public IP-only (auto-selects Let's Encrypt `shortlived`) or standalone domain | **Yes** (public `80/TCP` or `443/TCP`) | **No** (OS-trusted) | **Zero-tool public-IP choice** |

> **Notes**:
> - External `-tls-cert`/`-tls-key` files automatically **hot-reload with zero connection drops** (polled every 15s, plus immediate reload on `SIGHUP` on Linux/macOS).
> - **Built-in ACME IP certificates are an optional convenience feature, not a deployment requirement** (Let's Encrypt IP certs require the ~6-day `shortlived` profile and public reachability on `80/TCP` or `443/TCP`). See the [Center TLS & ACME Guide](TLS_AND_ACME.md) if you choose to enable it.

---

## 4. Deploying the Center Server (`acktier-server`)

The steps below use Linux with suggested ports `15662` / `15663` and example public IP `203.0.113.10` (substitute your domain or real IP).

### 4.1 Prepare Directories and TLS Certificate

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin acktier 2>/dev/null || true
sudo install -d -m 0755 /opt/acktier/bin /opt/acktier/tls
sudo install -d -m 0700 -o acktier -g acktier /opt/acktier/data
# Place acktier-server and acktierd into /opt/acktier/bin with chmod 755
```

- **With an existing domain certificate**: Copy `fullchain.pem` and `privkey.pem` to `/opt/acktier/tls/`, owned by `acktier` with key mode `0600`.
- **IP-only private CA (no port `80`/`443` needed)**: Generate the private CA and sign the IP-SAN server certificate on a **trusted offline admin / Owner workstation** (replace `203.0.113.10` with your center's public IP). **Never store `ca.key` on the center server or make it readable by the `acktier` service account:**

```sh
# Run on a trusted offline admin/Owner workstation (keep ca.key strictly offline)
mkdir -p ./acktier-pki && chmod 700 ./acktier-pki

openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
  -keyout ./acktier-pki/ca.key -out ./acktier-pki/ca.crt \
  -subj "/CN=AckTier Private CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"
chmod 600 ./acktier-pki/ca.key

cat > ./acktier-pki/server.ext <<'EOF'
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=IP:203.0.113.10,IP:127.0.0.1,DNS:localhost
EOF

openssl req -newkey rsa:2048 -nodes \
  -keyout ./acktier-pki/server.key -out ./acktier-pki/server.csr \
  -subj "/CN=203.0.113.10"

openssl x509 -req -in ./acktier-pki/server.csr \
  -CA ./acktier-pki/ca.crt -CAkey ./acktier-pki/ca.key -CAcreateserial \
  -out ./acktier-pki/server.crt -days 825 -sha256 \
  -extfile ./acktier-pki/server.ext

rm -f ./acktier-pki/server.csr ./acktier-pki/server.ext
```

Transfer **only** `server.crt` and `server.key` to the center server with minimal permissions (distribute `ca.crt` to nodes and keep `ca.key` offline):

```sh
# Run on the center server (install only server.crt and server.key; never ca.key)
sudo install -m 0644 -o acktier -g acktier ./server.crt /opt/acktier/tls/server.crt
sudo install -m 0600 -o acktier -g acktier ./server.key /opt/acktier/tls/server.key
```

### 4.2 Create and Start the `systemd` Service

Write `/etc/systemd/system/acktier-server.service` (keep `-admin-listen 127.0.0.1:15663` for SSH-tunnel access, or change to `:15663` if exposing HTTPS admin directly):

```ini
[Unit]
Description=AckTier Control & Relay Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=acktier
Group=acktier
RuntimeDirectory=acktier
AmbientCapabilities=CAP_NET_ADMIN
WorkingDirectory=/opt/acktier
ExecStart=/opt/acktier/bin/acktier-server \
  -listen :15662 \
  -admin-listen 127.0.0.1:15663 \
  -public-host 203.0.113.10 \
  -stun :15662 \
  -stun-alt :15663 \
  -tls-cert /opt/acktier/tls/server.crt \
  -tls-key /opt/acktier/tls/server.key \
  -data /opt/acktier/data/server.sqlite \
  -credentials-file /opt/acktier/data/server-credentials.json
Restart=on-failure
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

Enable and start:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now acktier-server
sudo systemctl status acktier-server
```

> **Bandwidth-limited center**: Add `-disable-relay-data` to keep policy distribution, STUN, and hole-punch signaling on the center while disabling data-plane forwarding (nodes use direct paths or Peer Mesh relays).

### 4.3 Retrieve the Initial Admin Password & Open the Console

On first boot, `acktier-server` generates a strong `adminPassword` in `/opt/acktier/data/server-credentials.json` (`0600`):

```sh
sudo cat /opt/acktier/data/server-credentials.json
```

- **Recommended (SSH tunnel, zero public admin exposure)**:
  ```sh
  ssh -L 15663:127.0.0.1:15663 <user>@203.0.113.10
  ```
  Then open `https://127.0.0.1:15663/admin/`.
- **Direct public HTTPS** (when `-admin-listen :15663`):
  Open `https://203.0.113.10:15663/admin/` (or `https://mesh.example.com:15663/admin/`).
- **Resetting a forgotten password**: Stop the center first (SQLite holds an exclusive lock), then run:
  ```sh
  sudo systemctl stop acktier-server
  sudo -u acktier /opt/acktier/bin/acktier-server reset-password -data /opt/acktier/data/server.sqlite
  sudo systemctl start acktier-server
  ```

### 4.4 Running the Center on Windows

```powershell
$CenterData = Join-Path $env:LOCALAPPDATA 'AckTier\center\private'
& "C:\Program Files\AckTier\acktier-server.exe" `
  -listen :15662 -admin-listen 127.0.0.1:15663 `
  -public-host 203.0.113.10 -stun :15662 -stun-alt :15663 `
  -tls-cert C:\AckTier\tls\server.crt -tls-key C:\AckTier\tls\server.key `
  -data (Join-Path $CenterData 'server.sqlite') `
  -credentials-file (Join-Path $CenterData 'server-credentials.json')
```

### 4.5 JSON/JSONC Config Files (`-config`) & Docker Quick Start

Both `acktier-server` (`-config` / `ACKTIER_SERVER_CONFIG`) and `acktierd` (`-config` / `ACKTIER_CONFIG`) accept JSONC configuration files with `//` and `/* */` comments, strict unknown-key rejection, and CLI flag override precedence:

- **Config file launch**: Copy [`deploy/config/server.example.json`](../deploy/config/server.example.json) (reverse-proxy center), [`deploy/config/server-acme-ip.example.json`](../deploy/config/server-acme-ip.example.json) (IP-only built-in ACME), or [`deploy/config/client.example.json`](../deploy/config/client.example.json) (node/router), and run `acktier-server -config /etc/acktier/server.json` or `acktierd -config /etc/acktier/client.json`.
- **Docker & Compose**: Mount `/etc/acktier/server.json` or `/etc/acktier/client.json` into the official GHCR containers (`ghcr.io/ackwrap/acktier-server:latest` and `ghcr.io/ackwrap/acktierd:latest`) or start from [`deploy/docker/docker-compose.server.yml`](../deploy/docker/docker-compose.server.yml), [`deploy/docker/docker-compose.caddy.yml`](../deploy/docker/docker-compose.caddy.yml), and [`deploy/docker/docker-compose.client.yml`](../deploy/docker/docker-compose.client.yml). Full schema and container examples: **[Docker Deployment & JSON/JSONC Configuration Guide](DOCKER_AND_CONFIG.md)**.

---

## 5. Choose a signing mode

1. Sign in to `/admin/` and initialize the default **Center-managed signing** mode. Use `-managed-owner` for unattended initialization.
2. Download `trust.json` and create an enrollment key. Deliver both (and `ca.crt` if needed) to each device over a trusted channel.

Alternatively, choose [Trusted node](OWNER_CONTROL.md#trusted-node-mode). The center waits for exactly one node to pair. Afterward, the center console is read-only; obtain `trust.json` and manage policy and enrollment directly from that node.

---

## 6. Deploying Nodes & Joining the Network (`acktierd`)

### 6.1 Start the Node Daemon

#### Linux (requires `/dev/net/tun` and `CAP_NET_ADMIN`)

```sh
sudo install -d -m 0700 /var/lib/acktier/node
sudo install -m 0600 ./trust.json /var/lib/acktier/node/owner-trust.json
# If center uses a private CA, also install ca.crt:
# sudo install -m 0644 ./ca.crt /var/lib/acktier/node/ca.crt

sudo /opt/acktier/bin/acktierd \
  -tun os \
  -state /var/lib/acktier/node/state.json \
  -owner-trust /var/lib/acktier/node/owner-trust.json \
  -tls-ca /var/lib/acktier/node/ca.crt   # omit for publicly trusted CA certs
```

#### Windows (Elevated PowerShell; keep `wintun.dll` beside `acktierd.exe`)

```powershell
$NodeData = Join-Path $env:ProgramData 'AckTier\node\private'
& "C:\Program Files\AckTier\acktierd.exe" `
  -tun os `
  -state (Join-Path $NodeData 'state.json') `
  -owner-trust C:\AckTier\trust.json `
  -tls-ca C:\AckTier\ca.crt   # omit for publicly trusted CA certs
```

#### Unprivileged / Container Smoke Mode

Pass `acktierd -tun memory -upnp=false -lan-discovery=false` when no OS TUN driver is available (test peers using `acktierd ping`).

### 6.2 Submit a Join Request

In a second terminal under the same account:

```sh
sudo /opt/acktier/bin/acktierd up \
  --server https://203.0.113.10:15662 \
  --auth-key "<ENROLLMENT_KEY>"
```

The node submits its join request and waits for Owner authorization.

### 6.3 Approve and publish

1. In `/admin/` → **Join requests**, verify the device's public key and click **Review enrollment** to add it to a policy draft (assigning overlay IPv4/IPv6 and optional ACL tags).
2. Configure Allow/Deny rules, review the draft, and sign and publish it from the console. In trusted-node mode, do this on the paired node with `acktierd trusted-node apply` instead.
3. Re-run `acktierd up` on the node (no `--auth-key` needed anymore):
   ```sh
   sudo /opt/acktier/bin/acktierd up --server https://203.0.113.10:15662
   ```

### 6.4 Auto-Start Node with Linux `systemd`

Once enrolled, add `-server https://203.0.113.10:15662` directly to `acktierd` (omitting `--auth-key`) in `/etc/systemd/system/acktierd.service`. **Keep the `-tls-ca` line when your center uses a private CA** (unless `ca.crt` is installed into the OS trust store); remove it if the center uses a publicly trusted CA certificate:

```ini
[Unit]
Description=AckTier Node Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/opt/acktier/bin/acktierd \
  -tun os \
  -state /var/lib/acktier/node/state.json \
  -owner-trust /var/lib/acktier/node/owner-trust.json \
  -tls-ca /var/lib/acktier/node/ca.crt \
  -server https://203.0.113.10:15662
Restart=on-failure
RestartSec=5
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

---

## 7. Daily Operations & Advanced Features

### 7.1 Essential CLI Diagnostics

```sh
acktierd status                         # Overlay IP, NAT type, peer paths, RTT, relay status
acktierd ping <node-name-or-overlay-IP> # End-to-end data-plane probe showing active transport
acktierd icmp-simulation                # Show local system ping settings
acktierd icmp-simulation on 15 25       # Choose a random delay of 15 to 25 ms per ping
acktierd icmp-simulation off            # Restore normal system pings
acktierd netcheck                       # Probe STUN reflexive addresses and NAT classification
acktierd down                           # Disconnect and restore system routes/DNS
```

You can also open **System ping simulation** on the peers page. This option defaults to off and persists locally. Changes take effect immediately. Use whole milliseconds from 1 to 60000. Set both limits to the same value for a fixed delay. This affects only system pings from this device to public IPs via the default exit route (IPv4 and IPv6). Mesh IPs and routed subnets use the real path, even when a subnet route covers public addresses. Direct bypass traffic, `acktierd ping` and in-app RTT measurements remain unchanged.

The device checks that the exit node is online and generates the reply locally. A simulated reply does not establish whether the final destination is reachable. Replies stop when the exit node is marked offline or the route is withdrawn. After an abrupt disconnect, a recent successful probe can remain valid for up to 1.5 seconds. Without a recent result, the live check can push the observed delay above the configured maximum.

### 7.2 Multi-Protocol Direct Transports & Public Peer-Relay Nodes

`acktierd` listens on `udp`, `tcp`, `hy2` (Hysteria 2 over QUIC/UDP), and `anytls` (AnyTLS over TLS/TCP):
- Disable any listener with an empty flag, e.g. `-tcp= -anytls=`.
- On a public VPS acting as a Peer Mesh stepping stone, bind 2 shared ports and force relay mode on:
  ```sh
  acktierd -tun os -relay-mode on \
    -udp :15664 -tcp :15664 \
    -hy2 :15665 -anytls :15665 \
    -state /var/lib/acktier/node/state.json \
    -owner-trust /var/lib/acktier/node/owner-trust.json \
    -tls-ca /var/lib/acktier/node/ca.crt \
    -server https://203.0.113.10:15662
  ```
  *(Open `15664` TCP+UDP and `15665` TCP+UDP in the cloud firewall; omit `-tls-ca` if using a publicly trusted CA certificate.)*

### 7.3 Subnet Routers & Exit Nodes

- **Access a remote LAN subnet (subnet route + ACL grant)**:
  To let an overlay node (for example `ccs`) reach non-AckTier devices on a LAN behind a gateway router (for example `192.168.110.0/24`), no CLI commands are needed on the client. Include both the **approved subnet route** on the gateway member and an **explicit subnet ACL rule** in the signed policy (note: full-mesh `autogroup:overlay` grants and default member ICMP cover only virtual overlay addresses and **do not** automatically allow LAN subnets):
  - **Trusted-node mode (OpenWrt / iStoreOS LuCI or desktop app) in 3 steps**:
    1. **Approve the gateway's subnet route**: Open **Policy & ACL → Members & approvals**, find the gateway router under **Authorized network members**, click **Edit**, enter `192.168.110.0/24` in **Approved subnet / exit routes (comma-separated CIDRs)**, and click **Save member**.
    2. **Add the subnet ACL rule**: Switch to **ACL rules** and click **New rule** (or **Add rules** in the desktop app):
       - **Action**: **Allow** (`accept`)
       - **Protocol**: **All protocols** (`*`, covering TCP, UDP, and ICMP ping; or choose `TCP` and specific ports such as `22,80,443`)
       - **Source**: Select the caller node (for example `ccs`)
       - **Destination**: Under **Custom IP, CIDR, or IP:port**, enter `192.168.110.0/24:*` (or define a host alias such as `"home-lan": "192.168.110.0/24"` first and enter `home-lan:*`), then click **Add → Save rule**.
    3. **Sign and publish**: Click **Sign & publish → Confirm & publish** in the top-right corner. The gateway enables forwarding/NAT and `ccs` installs the route to `192.168.110.0/24` automatically.
  - **Center-managed mode (`/admin/` web console)**:
    1. Optionally advertise the subnet from the gateway with `acktierd up --advertise-routes 192.168.110.0/24`, then approve or enter `192.168.110.0/24` in `/admin/` under **Nodes → Edit route settings** (or in the policy draft's member settings);
    2. Under **Policy & ACL**, click **Add rule** to allow `Source: ccs`, `Protocol: *`, `Destination: 192.168.110.0/24:*`;
    3. Click **Sign & publish now** (or **Save & apply**).
- **Exit node**:
  1. Gateway advertises exit: `acktierd up --advertise-exit-node`. Approve `0.0.0.0/0` (and `::/0`) plus ACL access (including UDP port 53 to the exit node for DNS).
  2. Client selects exit:
     ```sh
     acktierd exit-node <gateway-name>                          # Keep directly connected LANs by default
     acktierd exit-node --allow-lan-access=false <gateway-name> # Isolate the local LAN
     acktierd exit-node none
     ```
- **Linux forwarding**: `-exit-forwarding=auto` automatically prefers native Linux kernel forwarding + `nftables` NAT when safe, falling back cleanly to the userspace gVisor gateway otherwise.

### 7.4 MagicDNS & ACL Access Preview

- Manage MagicDNS enablement, suffix (default `ack.internal`), upstream nameservers, and signed STUN endpoints in `/admin/` → **DNS** (takes effect once signed and published).
- Use **Access controls → Access preview** to test new-connection Allow/Deny verdicts and rule origins side by side between published and draft policies without sending packets.

### 7.5 Running Behind a Reverse Proxy (Caddy / Nginx / Traefik / Panels)

If your server already runs **Caddy**, **Nginx**, **Nginx Proxy Manager (NPM)**, **Traefik**, **Lucky**, **1Panel / Baota**, or **Cloudflare Tunnel**, let the reverse proxy manage the domain's TLS certificate on `:443` and forward HTTP to a single loopback backend port (for IP-only servers without a domain, use built-in `-acme-hosts <PUBLIC_IP> -acme-tls-alpn 0.0.0.0:443` instead):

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

- Point `https://vpn.example.com` at `http://127.0.0.1:15662`, **enable WebSocket support**, and preserve `Host` and `X-Forwarded-Proto: https`.
- Node control (`/api/v1/*`), WebSocket `/relay`, and the Web console (`https://vpn.example.com/admin/`) all work over that single target, and nodes connect with `acktierd up --server https://vpn.example.com` (no custom port or `-tls-ca` needed).
- For isolated `/admin/` listeners, Docker bridge setups, `-config server.json` usage, and checked-in Caddy, Nginx, Traefik, Apache, and GUI panel templates ([`deploy/reverse-proxy/`](../deploy/reverse-proxy/README.md)), see the **[Reverse Proxy Deployment Guide](REVERSE_PROXY.md)**.

---

## 8. Troubleshooting & Operations Checklist

1. **`secfile: use a private state directory (0700)` on center startup**:
   - Run `chmod 700 /opt/acktier/data` so only the center service account owns and accesses the SQLite directory.
2. **Node cannot connect / TLS verification error**:
   - Confirm `15662/TCP` is open in the cloud firewall;
   - Verify the `--server` host/IP matches a SAN in the center's TLS certificate;
   - Pass `-tls-ca /path/to/ca.crt` when using a private CA.
3. **Node is online (`acktierd ping` works) but a TCP/UDP service times out**:
   - AckTier enforces **default deny**. Open **Access controls → Access preview** to verify an Allow rule covers the source, destination, protocol, and port, and confirm the signed policy was published.
4. **Backups & upgrades**:
   - Stop `acktier-server` before copying `server.sqlite` (and companion `-wal`/`-shm`/`-journal` files). Always maintain an offline backup of `signer.json`. See [Owner Control & Storage](OWNER_CONTROL.md) for full details.

### Measuring node and center control traffic

On the authenticated center admin listener, `GET /admin/api/map-traffic` reports
process-local counters for the selected tenant. Compare two samples:
`initMapBytes` and `broadcastMapBytes` count map stream response body bytes
(after optional compression), excluding keepalives, HTTP/TLS overhead and relay
payload. `perNodeTriggers` identifies the node and the reported fields that
changed. Several changes can coalesce into one broadcast; trigger counts are
not a byte attribution. Counters restart with the tenant runtime.

With a healthy map stream, a node sends unchanged heartbeats once every four
minutes, omitting the acknowledged link list. Changes are reported promptly.
Without a map stream, heartbeats run every 15 seconds; reconnecting sends a
full report. An idle direct peer normally checks its preferred path every 30
seconds (15 seconds for native UDP behind a detected NAT). Private peer
endpoints require a directly connected LAN and may not target this machine's
own private addresses. Wildcard listeners omit common container and tunnel
interfaces when advertising peer endpoints.

After a minute without payload traffic, a peer with no direct path scans its
candidates about once every five minutes. An idle, jittery direct path still
gets its roughly 30-second keepalive, but challenges alternative paths only
about every five minutes. After startup, unverified endpoints back off
independently per peer, address, port and transport: 15, 30, 60, 120, 240,
then 300 seconds. New payload traffic permits an early discovery round.
Changed endpoints, a local network switch, or loss of the active path reopen
discovery. These intervals do not limit payloads or established QUIC session
keepalives.

After 15 minutes without payload, ordinary peers stop direct and mesh RTT
probes. Selected exits, pinned relay paths and active forwarding hops stay
awake. A new packet wakes discovery and can use an available relay immediately
when policy allows. A transit hop, or a sender without a permitted center
relay, may try the last proven direct endpoint during revalidation. A failed
write or 15 seconds without confirmation withdraws that endpoint.
If the destination has no usable direct endpoint, automatic mesh routing can
wake a sleeping first-hop relay on a route to it, even without a center relay.
An idle node retains proven protocol capabilities for source routing until
there is evidence of failure or an endpoint or network change.

Idle mesh RTT checks use the last *attempt*, even if its reply was lost.
Peer-relay-only paths are measured at most once every five minutes in steady
state; center-only paths send no mesh RTT probes. Stable self-hosted STUN
mappings are checked once a minute, and successful NAT behavior measurements
are reused for two minutes. A network change restarts discovery immediately.
