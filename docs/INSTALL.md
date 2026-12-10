# Install and operate AckTier

> **Complete Bilingual Guides:** For a full end-to-end deployment and operations walkthrough (including recommended high-port layouts such as `15662`/`15663` with TCP/UDP port reuse, TLS choices, owner offline signing, routing, exit nodes, and ACL management), see the [Complete Usage & Deployment Guide (English)](USER_GUIDE.md) or [完整使用与部署指南（中文）](USER_GUIDE_ZH.md). For container deployments, JSON/JSONC config files, and port-`443` reverse proxies, see [Docker & JSON/JSONC Configuration](DOCKER_AND_CONFIG.md) and [Reverse Proxy Deployment](REVERSE_PROXY.md).

Download the bundle that matches your platform and role from [AckTier Releases](https://github.com/ackwrap/acktier/releases). A new deployment starts with the center and owner binding, followed by node enrollment and authorization. If a center is already running, start with [installing a client](#install-a-client).

## Choose a package

| Role | Filename prefix | Contents |
| --- | --- | --- |
| Run a center and its admin console | `acktier-center-` | `acktier-server` and `acktierd` |
| Manage a node with the desktop GUI | `acktier-desktop-` | Flutter app and matching `acktierd`. Windows x64: `.exe`; macOS Intel or Apple Silicon: `.pkg`; Linux x64: `.deb` or `.rpm`. Portable archives are also available. |
| Join a Windows or Linux device to the network | `acktier-client-` | `acktierd`. Windows bundles also include the matching `wintun.dll` and its license. |

| Filename suffixes | Operating systems | Architecture |
| --- | --- | --- |
| `windows-amd64.zip`, `linux-amd64.tar.gz` | Windows and Linux | 64-bit Intel or AMD (x86-64) |
| `windows-arm64.zip`, `linux-arm64.tar.gz` | Windows and Linux | 64-bit ARM (AArch64) |
| `windows-386.zip`, `linux-386.tar.gz` | Windows and Linux | 32-bit x86 |

On Windows, check **Settings > System > About** for the system type. On Linux, run `uname -m`. `x86_64` maps to `amd64`, `aarch64` to `arm64`, and `i386` through `i686` to `386`. The packages contain standalone executables and require no Go installation.

The examples use `v1.2.3`, `amd64`, and `mesh.example.com`. Substitute your downloaded version, architecture, and center address as you run each command on its intended host.

For Windows x64, run the desktop `.exe` setup and approve UAC. Launch AckTier
from Start. For macOS, open `macos-arm64.pkg` (Apple Silicon) or `macos-amd64.pkg`
(Intel), authorize the installation, then open **AckTier** in Applications. The
installers register and start `acktierd` at boot (Windows SCM or macOS launchd).
The desktop app uses the service's local IPC as your normal user; no LocalAPI TCP
port is added by a fresh install. Open the app to enroll with your center.

Upgrades retain existing system-service settings and enrollment. Windows Setup
closes the desktop before updating it and offers to open the new version once
the service starts. macOS Installer closes the installed app before updating
it and reopens it for the same console user if it was running. A profile used
only by a portable desktop app is separate and is not imported automatically.
On Windows, uninstall from **Settings > Apps > Installed apps**. On macOS,
run `sudo /Library/AckTier/acktierd service uninstall` before removing
`/Applications/AckTier.app` and `/Library/AckTier`. Both leave node data intact.
See `THIRD-PARTY-NOTICES.txt` in the Windows install folder or the macOS app's
`Contents/Resources`; Windows also includes `WINTUN-LICENSE.txt`.

For the Linux desktop GUI, download the `.deb` on Debian/Ubuntu or the `.rpm` on
Fedora-compatible systems (x86-64, glibc 2.38 or newer). Verify it against the
release checksums, then install the local file with `sudo apt install ./acktier-desktop-v0.2.7-linux-amd64.deb`
or `sudo dnf install ./acktier-desktop-v0.2.7-linux-amd64.rpm`. Open **AckTier**
from the applications menu or run `acktier-desktop` as your desktop user.
`apt` and `dpkg -i` run the same package post-install script. It restarts an
active `acktierd.service` if it is still running the binary replaced by the
package. An already-running Linux desktop that supports package-upgrade
handoff reopens itself as the same user; close and reopen older desktop builds
once after upgrading to a version with this support.

Building from source requires **Go 1.27.4 or newer**. Run `go build -o bin/ ./cmd/...` from the module root to build both binaries (`acktier-server` and `acktierd`).

### Run with Docker / GHCR images & JSONC config files

Multi-arch (`linux/amd64`, `linux/arm64`) images are published to GitHub Container Registry, and both binaries accept JSON/JSONC config files via `-config` (explicit CLI flags override config keys; unknown keys are rejected immediately):

- **Pure center server**: `ghcr.io/ackwrap/acktier-server:latest` (or `docker build --target server -t acktier-server:local .`). Mount [`deploy/config/server.example.json`](../deploy/config/server.example.json) to `/etc/acktier/server.json` (`ACKTIER_SERVER_CONFIG`) to load automatically:
  ```sh
  docker run -d --name acktier-server --restart unless-stopped \
    -p 127.0.0.1:15662:15662/tcp -p 3478:3478/udp -p 3479:3479/udp \
    -v /opt/acktier/server.json:/etc/acktier/server.json:ro \
    -v acktier-server-data:/var/lib/acktier-server \
    ghcr.io/ackwrap/acktier-server:latest
  ```
- **Client / router & CLI**: `ghcr.io/ackwrap/acktierd:latest` (or `docker build --target client -t acktierd:local .`), bundled with `iproute2`, `iptables`, and `nftables`. Mount [`deploy/config/client.example.json`](../deploy/config/client.example.json) to `/etc/acktier/client.json` (`ACKTIER_CONFIG`):
  ```sh
  docker run -d --name acktierd --restart unless-stopped \
    --cap-add NET_ADMIN --device /dev/net/tun:/dev/net/tun \
    -v /opt/acktier/client.json:/etc/acktier/client.json:ro \
    -v acktier-client-data:/var/lib/acktier \
    ghcr.io/ackwrap/acktierd:latest
  ```
  Run `docker exec acktierd acktierd status` or `acktierd ping <peer>` for diagnostics, or pass `-tun memory` for unprivileged containers.

For Docker Compose stacks ([`deploy/docker/`](../deploy/docker/)), full `server.json` / `client.json` field tables, and reverse-proxy templates ([`deploy/reverse-proxy/`](../deploy/reverse-proxy/README.md)), see the [Docker & JSON/JSONC Configuration Guide](DOCKER_AND_CONFIG.md) and [Reverse Proxy Deployment Guide](REVERSE_PROXY.md).

### Verify and extract

Put the package and `SHA256SUMS.txt` from the same release in one directory. In PowerShell, compute the package's SHA-256 and compare it with the corresponding line in the checksum file. After they match, use an elevated PowerShell to extract the package to `Program Files`.

```powershell
$Version = 'v1.2.3'
$Role = 'client'  # Use center for a center installation.
$Name = "acktier-$Role-$Version-windows-amd64"
Get-FileHash -Algorithm SHA256 -LiteralPath ".\$Name.zip"
Select-String -SimpleMatch "$Name.zip" -LiteralPath .\SHA256SUMS.txt
$InstallRoot = Join-Path $env:ProgramFiles 'AckTier'
Expand-Archive -LiteralPath ".\$Name.zip" -DestinationPath $InstallRoot
$Bin = Join-Path $InstallRoot $Name
```

On Linux, verify the downloaded packages with `sha256sum` before extracting.

```sh
version=v1.2.3
role=client  # Use center for a center installation.
name="acktier-$role-$version-linux-amd64"
sha256sum --ignore-missing --check SHA256SUMS.txt
sudo install -d -m 0755 /opt/acktier
sudo tar -xzf "$name.tar.gz" -C /opt/acktier
bin="/opt/acktier/$name"
```

Each version has its own directory. Keep credentials and run state in a protected directory accessible to the service account or administrators. In the following commands, `$Bin` or `$bin` refers to the extracted directory for the current role. Set it again in each new terminal.

## Install the center

### Start the center and select a signing mode

Start with loopback listeners on the center host. A regular deployment account can run the center. On first start, it creates the database and writes the initial `adminPassword` to the specified credentials file. Keep those credentials out of chats, tickets, and logs.

**Windows PowerShell**

```powershell
$CenterData = Join-Path $env:LOCALAPPDATA 'AckTier\center\private'
$CenterArgs = @(
    '-data', (Join-Path $CenterData 'server.sqlite')
    '-credentials-file', (Join-Path $CenterData 'server-credentials.json')
    '-listen', '127.0.0.1:8080'
    '-admin-listen', '127.0.0.1:8081'
    '-stun=', '-stun-alt='
)
& (Join-Path $Bin 'acktier-server.exe') @CenterArgs
```

**Linux**

```sh
center_data="$HOME/.local/state/acktier-center/private"
"$bin/acktier-server" -data "$center_data/server.sqlite" \
  -credentials-file "$center_data/server-credentials.json" \
  -listen 127.0.0.1:8080 -admin-listen 127.0.0.1:8081 -stun= -stun-alt=
```

1. Open `http://127.0.0.1:8081/admin/` and sign in with the initial password. Initialize the default **Center-managed signing** mode.
2. Download `trust.json` and create an enrollment key in the console. Deliver both to the intended device through a trusted channel.

Choose [Trusted node](OWNER_CONTROL.md#trusted-node-mode) instead if the center should only distribute policy. The console waits for one node to pair and then becomes read-only; use the paired node for enrollment and policy changes.

### Enable remote enrollment

Set up DNS for a name the nodes can reach and obtain a server certificate for that name. Stop the loopback process, then restart the center with the same database and credentials file and the options below. On Windows, use the actual certificate paths in `$CenterArgs` and replace the loopback listener and STUN overrides as shown.

```sh
"$bin/acktier-server" -data "$center_data/server.sqlite" \
  -credentials-file "$center_data/server-credentials.json" \
  -listen 0.0.0.0:8443 -public-host mesh.example.com \
  -admin-listen 127.0.0.1:8081 \
  -tls-cert /etc/acktier/tls/fullchain.pem -tls-key /etc/acktier/tls/privkey.pem
```

| Port in the example | Purpose and access |
| --- | --- |
| `8443/TCP` | Node coordination and center relay. Allow access from participating nodes, which use `https://mesh.example.com:8443`. |
| `3478/UDP` and `3479/UDP` | Default STUN ports. Keep both listeners and allow access from nodes when using the center's STUN service. |
| `8081/TCP` | Admin console and API. Keep this loopback listener local or place the management endpoint on a restricted network. |

After enabling TLS, the admin console also uses HTTPS. Access it using the certificate hostname. For a loopback-only management listener, connect through an authorized tunnel and resolve the certificate name to the tunnel's local endpoint. For a private CA, pass `-tls-ca` and the trusted CA PEM path to `acktierd`.

For a bandwidth-limited center, add `-disable-relay-data` to the `acktier-server` start command. The center continues to distribute policy, serve STUN, and forward peer handshake and hole-punch signaling. It does not forward tunnel data. Updated nodes use direct or Peer Mesh routes for data and show `Center relay: signaling only` in `acktierd status`. If neither route is usable, application traffic cannot reach the peer through this center. Older nodes may still send data to the center, which drops it instead of forwarding it.

## Install a client

No `trust.json` file is required on the client; `acktierd` acquires and pins the center's Owner public key automatically on first enrollment. System TUN mode creates a virtual interface named `acktier0` (or `utunN` on macOS). Use `-ifname` to set a different name when needed. Use the same operating-system account to run the daemon and enroll the node.

### Windows

Open an elevated PowerShell. Check that `acktierd.exe` and the matching architecture's `wintun.dll` are in the same directory. The daemon creates its private state directory when it starts.

```powershell
$NodeData = Join-Path $env:ProgramData 'AckTier\client\private'
& (Join-Path $Bin 'acktierd.exe') -tun os -state (Join-Path $NodeData 'state.json')
```

Leave the daemon running and use a second elevated PowerShell under the same account to join. Substitute the actual enrollment key. Keep it out of shared terminals, screen recordings, and persistent shell history.

```powershell
& (Join-Path $Bin 'acktierd.exe') up --server https://mesh.example.com:8443 --auth-key '<ENROLLMENT_KEY>'
```

### Linux

Verify that `test -c /dev/net/tun` succeeds and that `ip` is available. System TUN requires `CAP_NET_ADMIN`. The example uses `sudo`. Create the private state directory before starting the daemon.

```sh
sudo install -d -m 0700 /var/lib/acktier/node-private
sudo "$bin/acktierd" -tun os -state /var/lib/acktier/node-private/state.json
```

Open a second terminal and submit the request with the same privileges and client directory.

```sh
sudo "$bin/acktierd" up --server https://mesh.example.com:8443 --auth-key '<ENROLLMENT_KEY>'
```

### Approve the node and verify connectivity

1. When the node reports that approval is pending, open **Join requests** in the center console. Verify the public key and its source, then add the requester to a draft. Use ACL sources, destinations, and ports appropriate for the services it needs.
2. Export the complete `policy.json` and copy it to the current directory on the owner computer. Reuse the variables from owner setup. On Windows, run `& (Join-Path $Bin 'acktierd.exe') owner sign --dir $OwnerDir --policy .\policy.json`. On Linux, run `"$bin/acktierd" owner sign --dir "$owner_dir" --policy ./policy.json`. Open **Publish authorization** in the console and upload `authorization.json` from the owner directory. See the [owner and policy guide](https://github.com/ackwrap/acktier/blob/main/docs/OWNER_CONTROL.md) for details.
3. Using the original state file, run `acktierd up --server https://mesh.example.com:8443` again on the node. It can reuse persisted registration credentials. Run `acktierd status` to check the connection and overlay address. Use `acktierd ping <node-name-or-overlay-IP>` to test a peer, then access a service allowed by the ACL. Use `acktierd.exe` on Windows and `sudo` as shown on Linux.

## Configure direct peer transports

`acktierd` listens for `udp`, `tcp`, `hy2` (Hysteria 2 over UDP), and `anytls` (AnyTLS over TCP). All four carry AckTier frames. HY2 and AnyTLS run in the node daemon and accept only the AckTier peer service. To disable a listener, pass an empty address, for example `-udp= -hy2=` on both nodes to use only TCP-based direct paths. Use `acktierd status` or `acktierd ping` to see which path is active.

HY2 needs a reachable UDP listener and AnyTLS needs a reachable TCP listener. With `-upnp` enabled, AckTier requests port mappings for its listeners when the router supports it. On a node with a public IP, set a fixed port using `-hy2 0.0.0.0:443` or `-anytls 0.0.0.0:443` if the firewall requires a specific UDP or TCP port. Bare UDP performs AckTier's STUN and coordinated hole punching. Nodes can use the center relay when no usable direct path is available.

The new transports use ephemeral TLS certificates. Node identity and access are enforced by AckTier's authenticated end-to-end session, owner authorization, and ACL.

## Use an exit node

1. On the gateway, run `acktierd up --advertise-exit-node`. Approve `0.0.0.0/0` and `::/0` in the owner's signed policy. Grant the intended clients access to the required Internet destinations and to UDP port 53 on the gateway's overlay identity for exit DNS. For example, an ACL destination of `tag:exit:53` permits clients to use DNS on a gateway with `tag:exit`.
2. On the client, run `acktierd -tun os` with your existing state and trust settings. System routing requires administrator privileges on Windows and root on macOS. On Linux, install `ip` (iproute2) and `nft` (nftables), and run with access to `/dev/net/tun`, `CAP_NET_ADMIN`, and permission to configure system DNS (usually as root). On macOS, build the native binaries from source. Use matching AckTier versions on the client and gateway for encrypted exit DNS.
3. Run `acktierd exit-node <gateway-name>`, then `acktierd status`. The full subnet of each directly connected LAN remains accessible by default. Use `--allow-lan-access=false` to isolate them, or `--allow-lan-access=true` to restore LAN access. Omitting the flag keeps the saved setting.
4. For another LAN behind a router, set **Direct destinations (IP/CIDR)** beside the exit selector, or run `acktierd exit-node <gateway-name> --exit-bypass=192.168.100.0/24`. Enter the subnet to allow the whole LAN, or an IP for a single destination. The list starts empty. The flag replaces the list, `--exit-bypass=` clears it, and omitting it keeps the saved list. Overlay and approved subnet destinations still go through AckTier.

The system client captures both IP families. A family without an approved exit route stays blocked. MagicDNS answers overlay names locally and sends other queries to the selected exit. If the exit becomes unreachable, AckTier keeps the routes and DNS in place and reports the problem in `status`. Switch to another approved gateway, or run `acktierd exit-node none` to restore normal Internet and DNS access. `acktierd down` and normal daemon shutdown also remove the installed routes and DNS settings.

On Linux, the exit resolver also handles domains scoped to a physical link by `systemd-resolved`. Outbound DNS to a physical interface on ports 53 and 853 is blocked even with LAN access enabled. AckTier's own underlay sockets can still reach the physical resolvers for bootstrap. AckTier reports a policy routing conflict if an earlier system rule could take precedence over exit capture.

On Windows, AckTier assigns MagicDNS to Wintun and installs a default NRPT rule. A dynamic Windows Filtering Platform (WFP) guard blocks traffic outside Wintun, loopback, AckTier's underlay connections, necessary DHCP and IPv6 neighbor discovery, and any explicitly allowed local LAN. This guard remains in place while AckTier repairs missing capture routes. A separate DNS guard blocks physical DNS and DoT on ports 53 and 853 even when LAN access is enabled. The kernel removes the dynamic WFP filters if the process exits unexpectedly. Note that Windows Sandbox sets `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Containers\SendDnsToHost=1`, causing its guest `Dnscache` service to forward DNS RPCs over Hyper-V sockets directly to the host instead of using guest NRPT or Wintun.

Windows exit mode requires the WFP traffic guard. If only the DNS guard fails, AckTier can use verified Windows Firewall DNS rules and report degraded protection. These fallback rules also block AckTier's own physical DNS lookups, so they cannot bootstrap a center that requires DNS resolution. If the traffic guard cannot be installed, `status` reports a hard error even when the DNS fallback is active.

If an older Linux build left an AckTier override in `/etc/resolv.conf` after being killed, restore your normal resolver configuration before enabling the exit. Older builds did not save an on-disk backup, so the original file cannot be reconstructed automatically. Current builds save and restore that backup across restarts.

On macOS, AckTier saves the original DNS for each network service before changing it and applies exit DNS to services that appear later. If a crash leaves an override, the next system-TUN start without an exit restores the saved DNS. Legacy overrides created before a backup existed require restoring the original network-service DNS manually.

By default (`-exit-forwarding=auto`), a Linux system-TUN gateway automatically enables native kernel forwarding and NAT when `ip`, `nft`, `/dev/net/tun`, and `CAP_NET_ADMIN` are available and no restrictive host `forward` firewall (such as Docker `FORWARD DROP` or `firewalld`) would block forwarded packets; otherwise it falls back seamlessly to the userspace gVisor gateway (`acktierd status` reports the active mode under `gatewayForwarding`). Pass `-exit-forwarding=kernel` to require native Linux forwarding (adding kernel ICMP handling and GRE via `"proto": "gre"` in an ACL, while existing host firewall rules may need explicit allowance), or `-exit-forwarding=userspace` to force the userspace gVisor TCP/UDP gateway with real ICMP echo probes. On Linux, if the service account cannot open a datagram ping socket, the daemon can use `CAP_NET_RAW` for Echo instead. It does not change `net.ipv4.ping_group_range`.

## Start automatically

Verify that the node starts and can join in the foreground before configuring a service. Once enrolled, start with the same `-state` and add `-server https://mesh.example.com:8443` to connect automatically. Keep the trust and TLS settings and omit the enrollment key from service configuration.

**Windows.** In Task Scheduler, create an **At startup** task. Use the absolute path to `acktierd.exe` or `acktier-server.exe`. Supply the verified arguments and absolute paths to state, trust, and certificate files. Run the task as the original account even when it is logged out. Select **Run with highest privileges** for a node and use the regular deployment account for a center. Check **Last Run Result**, then verify the console or run `acktierd status`.

**Linux.** Write the following example to `/etc/systemd/system/acktierd.service`. Replace the executable path and center URL. Use the state and trust files created above.

```ini
[Unit]
Description=AckTier node
Wants=network-online.target
After=network-online.target

[Service]
ExecStart=/opt/acktier/acktier-client-v1.2.3-linux-amd64/acktierd -tun=os -state=/var/lib/acktier/node-private/state.json -server=https://mesh.example.com:8443
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
```

Stop the foreground daemon, enable the service, and check its status and logs.

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now acktierd
sudo systemctl status acktierd
sudo journalctl -u acktierd -n 50
```

For the center, use the same structure in `acktier-server.service` (you can also replace long flag lists with `-config /etc/acktier/server.json` on either `acktier-server` or `acktierd`). Set `ExecStart` to the verified start command with absolute paths and add `User=` under `[Service]` for the existing deployment account. The account needs write access to the database directory and read access to the TLS private key. For zero-downtime certificate hot-reloading, reverse-proxy TLS termination, and optional built-in ACME (including Let's Encrypt `shortlived` public IPv4/IPv6 certificates), see [Center TLS & ACME](TLS_AND_ACME.md) and [Reverse Proxy Deployment](REVERSE_PROXY.md). Run `systemctl enable --now acktier-server` to start it.

## Upgrade, remove, and troubleshoot

For the three-tier **Exit protection** selector, upgrade the desktop app and its local `acktierd` together. On OpenWrt, install `acktierd` and `luci-app-acktier` from the same release, including the LuCI bundle, the AckTier rpcd bridge and its ACL for `set_exit_protection`. Existing `POST /local/v1/exit-node` clients remain compatible, but the new selector requires `PATCH /local/v1/exit-node` and does not fall back to `POST` on older daemons.

- **Upgrade.** Stop the service you intend to upgrade. Back up the center SQLite database with any companion journal files, the node state, and the owner signing directory. Verify and extract the new package, then update the executable path in the existing service or scheduled task. The unified node and CLI executable is `acktierd` (`acktierd.exe` on Windows), which replaces both the older `acktier-node` and `acktier` binaries. Keep using the exact same `-state` path (and working directory and options, omitting any legacy `-owner-trust` flag) so the node retains its existing key and authorization without re-enrolling. After restarting, check the console, node status, and service traffic. Follow the release notes for coordinated center and node upgrades when protocols change.
- **Remove.** Run `acktierd down` to disconnect a node. Stop the process, disable automatic startup, and remove the corresponding version's program directory. For a decommissioned device, publish a signed policy revoking its membership. Back up or migrate any retained data before removing the state directory.
- **Center unreachable.** Confirm that the node uses the coordination port, which is `8443` in the example. Check DNS, the TLS certificate name, the system clock, and firewalls. For a private CA, confirm the node's `-tls-ca` path.
- **Waiting for approval.** Verify that the active signed authorization contains the device's public key. Reuse the state file from the initial request and run `acktierd up` again.
- **System TUN fails to start.** On Windows, check elevation, DLL location, and architecture. On Linux, check `/dev/net/tun`, `ip`, and `CAP_NET_ADMIN`. Keep the service account and state path consistent when moving to a service.
- **Node is online but a service is unreachable.** Verify overlay connectivity, then check the target service's bind address, firewall, and ACL for the target port.
