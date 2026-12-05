# Center TLS, Zero-Downtime Hot Reload, and Optional Built-in ACME (IP & Domain)

> **Deployment Note:** Built-in ACME public IP certificates (`shortlived`) are an **optional convenience / preview feature**, **not** a mandatory requirement for deploying AckTier. For most production deployments, we recommend binding custom non-privileged ports (such as `15662` for nodes/relay and `15663` for the admin console) with standard domain or private-CA PEM files (`-tls-cert` / `-tls-key`), which require neither port `80` nor port `443` and still support automatic zero-downtime hot reload.
>
> For full end-to-end installation and operations instructions, see the [Complete Usage & Deployment Guide (English)](USER_GUIDE.md) or [完整使用与部署指南（中文）](USER_GUIDE_ZH.md).

`acktier-server` supports two production TLS modes with **zero external dependencies** and **zero-downtime hot reloading** (active node control streams, center relay sessions, and Web console sessions remain connected when certificates rotate):

1. **External PEM files (`-tls-cert` / `-tls-key`, Recommended Standard Mode)**: Loads certificates managed by external tools (`acme.sh`, `certbot`, cloud PKI, or a private CA) on any custom port (e.g. `15662` / `15663`) without opening `80/TCP` or `443/TCP`, and automatically hot-reloads them whenever the files change on disk (polled every 15 seconds) or on `SIGHUP` (Linux/macOS).
2. **Optional Built-in ACME (`-acme-hosts`)**: Automatically obtains, caches, serves, and renews publicly trusted TLS certificates from Let's Encrypt (or any RFC 8555 CA) for **domain names** or **public IPv4/IPv6 addresses** (requires `80/TCP` or `443/TCP` reachability).

---

## 1. Prerequisites for Public IP Certificates

Let's Encrypt issues publicly trusted certificates for public IPv4 and IPv6 addresses under the following rules:

- **Public unicast IP only**: RFC 1918 / link-local / loopback addresses (`10.x`, `172.16.x`, `192.168.x`, `127.0.0.1`) cannot be validated.
- **Short-lived profile (`shortlived`)**: Let's Encrypt requires the ACME `shortlived` profile (~6-day / ~160-hour validity) for IP identifiers. `acktier-server` automatically detects IP addresses in `-acme-hosts`, requests `profile: "shortlived"`, omits `Subject.CommonName` from the CSR as required, and renews automatically when less than 1/3 of the lifetime remains (~every 4 days).
- **Supported challenges** (IP addresses do not support `DNS-01` and cannot use alternate validation ports):
  - **`TLS-ALPN-01` on `443/TCP`** (RFC 8737 + RFC 8738 `.in-addr.arpa` / `.ip6.arpa` SNI)
  - **`HTTP-01` on `80/TCP`** (`/.well-known/acme-challenge/<token>`)
- **Multi-perspective reachability**: Validation requests originate from multiple external Internet vantage points, so your cloud firewall / security group must allow inbound `443/TCP` (for `TLS-ALPN-01`) or `80/TCP` (for `HTTP-01`) from `0.0.0.0/0` (and `::/0` if including an IPv6 address).

---

## 2. CLI Flags Reference

| Flag | Default | Description |
| --- | --- | --- |
| `-acme-hosts` | `""` | Comma-separated public IPv4/IPv6 addresses and/or domain names (e.g. `203.0.113.10`, `203.0.113.10,2001:db8::1`, or `mesh.example.com`). Mutually exclusive with `-tls-cert`/`-tls-key`. |
| `-acme-email` | `""` | Optional contact email registered with the ACME account. |
| `-acme-http` | `""` | Listen address for `HTTP-01` validation (e.g. `:80`). Serves only `/.well-known/acme-challenge/<token>` and returns `404` for other paths. |
| `-acme-tls-alpn` | `""` | Optional dedicated `TLS-ALPN-01` listen address (e.g. `:443`) when neither `-listen` nor `-admin-listen` binds port `443`. |
| `-acme-profile` | `""` (auto) | ACME certificate profile override. When empty, automatically sets `shortlived` if any entry in `-acme-hosts` is an IP address; otherwise uses the CA default. |
| `-acme-staging` | `false` | Use Let's Encrypt Staging (`acme-staging-v02.api.letsencrypt.org`) for safe testing without hitting production rate limits. |
| `-acme-directory` | Let's Encrypt Prod | Custom RFC 8555 ACME directory URL (overrides `-acme-staging`). |
| `-acme-cache-dir` | `<dir-of--data>/acme` | Private (`0700`) directory storing `account.key`, `account.json`, `cert.pem`, and `key.pem` (`0600`). |
| `-tls-cert` / `-tls-key` | `""` | External PEM certificate chain and private key. Automatically hot-reloaded on file change or `SIGHUP`. |

> **Challenge precedence**: Loopback-only `:443` listeners (such as `127.0.0.1:443`) never enable `TLS-ALPN-01`. When `-acme-http` is explicitly configured without `-acme-tls-alpn`, `acktier-server` prefers `HTTP-01` first (even if a main listener is on `:443`). When `-acme-tls-alpn` is explicitly set or only a public `:443` listener is configured, `TLS-ALPN-01` is preferred.

---

## 3. Deployment Topologies (Using Suggested Ports `15662` / `15663`)

Because TCP and UDP port numbers are independent in the OS kernel, STUN (UDP) can share the same port numbers as the node control/relay listener (TCP) and admin console (TCP). The examples below use `15662` (node control/relay + primary STUN) and `15663` (admin console + secondary STUN) as suggested custom non-privileged ports — substitute any free ports you prefer.

### Standard Recommended Topology: External PEM Certificate on `15662` + `15663` (No Port `80`/`443`)

Best for standard production deployments using an existing domain certificate (or private CA):

- Firewall: **`15662` (TCP + UDP)**, **`15663` (UDP; TCP optional/restricted to admin IPs or loopback `127.0.0.1:15663`)**

```sh
/opt/acktier/bin/acktier-server \
  -listen :15662 \
  -admin-listen 127.0.0.1:15663 \
  -public-host mesh.example.com \
  -stun :15662 \
  -stun-alt :15663 \
  -tls-cert /etc/acktier/tls/fullchain.pem \
  -tls-key /etc/acktier/tls/privkey.pem \
  -data /opt/acktier/data/server.sqlite \
  -credentials-file /opt/acktier/data/server-credentials.json
```

### Optional ACME Topology A: Keep `15662` + `15663`, Validate via `HTTP-01` on `:80` (Dual-Stack IPv4 + IPv6)

Useful when you want to keep `15662`/`15663` as your service ports while optionally issuing a dual-stack IPv4 + IPv6 certificate over `80/TCP`:

- Firewall: **`80` (TCP)**, **`15662` (TCP + UDP)**, **`15663` (TCP + UDP)** (allow `0.0.0.0/0` and `::/0` for dual-stack)

```sh
/opt/acktier/bin/acktier-server \
  -listen :15662 \
  -admin-listen :15663 \
  -public-host 203.0.113.10 \
  -stun :15662 \
  -stun-alt :15663 \
  -acme-hosts 203.0.113.10,2001:db8::1 \
  -acme-http :80 \
  -data /opt/acktier/data/server.sqlite \
  -credentials-file /opt/acktier/data/server-credentials.json
```

### Optional ACME Topology B: Keep `15662` + `15663`, Dedicated `TLS-ALPN-01` on `:443`

Useful when `80/TCP` is blocked by an ISP or cloud policy and you want to keep `-listen` on `15662`:

- Firewall: **`443` (TCP)**, **`15662` (TCP + UDP)**, **`15663` (TCP + UDP)**

```sh
/opt/acktier/bin/acktier-server \
  -listen :15662 \
  -admin-listen :15663 \
  -public-host 203.0.113.10 \
  -stun :15662 \
  -stun-alt :15663 \
  -acme-hosts 203.0.113.10 \
  -acme-tls-alpn :443 \
  -data /opt/acktier/data/server.sqlite \
  -credentials-file /opt/acktier/data/server-credentials.json
```

### Optional ACME Topology C: Minimal 2-Port ACME Setup (`443` + `15663`)

Multiplexes `TLS-ALPN-01` directly on `-listen :443` alongside node HTTPS/Relay traffic. **Port `80/TCP` is not needed**, and only **2 port numbers** need to be opened in the cloud firewall:

- **`443` (TCP + UDP)**: Node HTTPS/Relay + `TLS-ALPN-01` ACME auto-renewal (TCP) + Primary STUN (UDP)
- **`15663` (TCP + UDP)**: Web Admin Console `/admin/` (TCP, can be restricted to your admin IP or bound to `127.0.0.1:15663` via SSH tunnel) + Secondary STUN (UDP)

```sh
/opt/acktier/bin/acktier-server \
  -listen :443 \
  -admin-listen :15663 \
  -public-host 203.0.113.10 \
  -stun :443 \
  -stun-alt :15663 \
  -acme-hosts 203.0.113.10 \
  -acme-email ops@example.com \
  -data /opt/acktier/data/server.sqlite \
  -credentials-file /opt/acktier/data/server-credentials.json
```

---

## 4. Linux `systemd` Example (Optional Non-Root Binding of Ports 80 / 443)

When using non-privileged ports like `15662`/`15663` with `-tls-cert`/`-tls-key`, no special capabilities are needed. If you opt into built-in ACME on port `80` or `443`, do **not** run `acktier-server` as `root`; grant `CAP_NET_BIND_SERVICE` in the systemd unit instead:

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
WorkingDirectory=/opt/acktier
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
NoNewPrivileges=true
ExecStart=/opt/acktier/bin/acktier-server \
  -listen :15662 \
  -admin-listen :15663 \
  -public-host 203.0.113.10 \
  -stun :15662 \
  -stun-alt :15663 \
  -acme-hosts 203.0.113.10 \
  -acme-http :80 \
  -data /opt/acktier/data/server.sqlite \
  -credentials-file /opt/acktier/data/server-credentials.json
Restart=on-failure
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

Make sure the state directory is private (`0700`) before starting:

```sh
sudo install -d -m 0700 -o acktier -g acktier /opt/acktier/data
sudo systemctl daemon-reload
sudo systemctl enable --now acktier-server
sudo journalctl -u acktier-server -f
```

Look for the log line confirming issuance:

```text
[acme] installed certificate for 203.0.113.10 (valid until ...)
```

Once a Let's Encrypt certificate is installed, browsers trust `https://<IP>:15663/admin/` without warnings, and nodes connect directly to `https://<IP>:15662` (or `:443` in Topology C) **without needing `-tls-ca`**.

---

## 5. Testing Safely with Let's Encrypt Staging

Before issuing a production certificate on a new server (to avoid Let's Encrypt production rate limits while debugging firewall rules), pass `-acme-staging` and a separate `-acme-cache-dir`:

```sh
/opt/acktier/bin/acktier-server \
  -listen :15662 -admin-listen 127.0.0.1:15663 \
  -public-host 203.0.113.10 -stun :15662 -stun-alt :15663 \
  -acme-hosts 203.0.113.10 -acme-http :80 -acme-staging \
  -acme-cache-dir /opt/acktier/data/acme-staging \
  -data /opt/acktier/data/server.sqlite
```

After verifying `[acme] installed certificate ...` in the logs, remove `-acme-staging` and `-acme-cache-dir` to issue the trusted production certificate in `/opt/acktier/data/acme`.

---

## 6. External Certificate Hot-Reload (`-tls-cert` / `-tls-key`)

If you prefer managing certificates externally (for example with `acme.sh`, `certbot`, or an internal CA):

- Start `acktier-server` with `-tls-cert /path/to/fullchain.pem -tls-key /path/to/privkey.pem`.
- `acktier-server` polls both files every **15 seconds** and atomically swaps the in-memory certificate whenever size or modification time changes.
- To reload immediately in a renewal hook on Linux/macOS, send `SIGHUP`:
  ```sh
  sudo systemctl kill -s HUP acktier-server
  ```
- If a certificate or key file is partially written or invalid during reload, `acktier-server` logs a warning and keeps serving the previous valid certificate without dropping traffic.

---

## 7. Persistence, Renewal Schedule, and Troubleshooting

- **Cached files**: Stored under `-acme-cache-dir` (`0700` dir, `0600` files):
  - `account.key` / `account.json` — persisted ECDSA P-256 ACME account key and CA directory URL.
  - `cert-bundle.json` — atomically committed bundle storing the active certificate chain, ECDSA P-256 private key, and issuing ACME directory URL. On restart, `acktier-server` loads this immediately without contacting the CA unless renewal is due, `-acme-hosts` changed, or the configured ACME directory changed (e.g. switching from Staging to Production).
- **Renewal cadence**: Background checker runs every **1 hour** and renews when less than **1/3** of the certificate's lifetime remains (~48 hours remaining for a 6-day IP certificate; ~30 days remaining for a 90-day domain certificate). Failed renewals back off exponentially (`1m → 5m → 15m → 1h`) while continuing to serve the active certificate.
- **Common errors**:
  - `bind ... permission denied` on `:80` or `:443`: Add `AmbientCapabilities=CAP_NET_BIND_SERVICE` to the systemd service (or run `sudo setcap cap_net_bind_service=+ep /opt/acktier/bin/acktier-server`).
  - `connection refused` / `timeout` in ACME challenge error: Verify cloud firewall allows inbound `443/TCP` (for `TLS-ALPN-01`) or `80/TCP` (for `HTTP-01`) from `0.0.0.0/0` (and `::/0` for IPv6), and verify no other process (`nginx`, `caddy`) is bound to that port.
  - `does not advertise profile "shortlived"`: Confirm you are using Let's Encrypt (`acme-v02.api.letsencrypt.org`) or a CA that supports `draft-ietf-acme-profiles`, or override `-acme-profile` for custom CAs.
