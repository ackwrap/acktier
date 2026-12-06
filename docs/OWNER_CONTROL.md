# Signing modes and device trust

AckTier nodes always verify Ed25519-signed policy snapshots against a pinned root public key (`trust.json`). On first run, the center supports two signing modes over this same protocol:

1. **Center-managed signing (default in Web setup, recommended for self-hosted trusted servers):** The center generates and keeps an Ed25519 signing key in an owner-only local file (`managed-signer.json` next to `-data`, or `-managed-signer`), publishes the initial signed snapshot, lets administrators sign and publish policy drafts directly in `/admin/`, and renews the active snapshot automatically before it expires. Pass `-managed-owner` to initialize noninteractively; subsequent restarts load `managed-signer.json` automatically.
2. **Trusted node:** One online node holds the private signing key. Start pairing in `/admin/`; the center waits for a signed connection from the selected node. After pairing, the console is a read-only observer. Device membership, enrollment keys, DNS, routes, and ACLs are administered from the trusted node. The center verifies and distributes signed policy.

Back up a managed center's SQLite database and its `managed-signer.json` together while the center is stopped. A managed database will refuse to start without its matching key; restore the original signer rather than generating a new one. If first-time setup was interrupted, retry managed setup with the same address pool settings to finish it.

## Trust boundaries

| Role | Responsibilities | Trust boundary |
| --- | --- | --- |
| Signing authority | Signs node identity, address, ACL, DNS, subnet, and exit authorization | The signing key stays on the center in **managed mode**, and stays on exactly one selected node in **trusted-node mode**. A transport `NodeKey` is distinct from its Ed25519 management and policy key. |
| Center | Receives requests, maintains connection hints, verifies and distributes signed snapshots, and provides STUN and relaying | Membership, key rotations, ACL grants, and routes always require a valid owner signature. |
| Node | Pins the owner public key (`trust.json`), verifies signatures, rejects rollback, and handles traffic using signed policy | Center admin tokens, `PreAuthKey`, and TLS certificates provide separate transport or enrollment credentials. |

In **managed mode**, `/admin/` manages enrollment, drafts, signing and policy status. In **trusted-node mode**, the console shows status, active policy and audit. The server rejects Web writes to network settings even with an authenticated administrator session.

## Initial setup and enrollment

### Start the center

For a loopback test, start the center without an existing owner binding.

```bash
acktier-server -listen 127.0.0.1:8080 -admin-listen 127.0.0.1:8081 -stun= -stun-alt=
```

Open [http://127.0.0.1:8081/admin/](http://127.0.0.1:8081/admin/) and sign in with the dedicated Web administrator password. The generated initial password is stored as `adminPassword` in the private `./data/server-credentials.json` file. The database stores an Argon2id hash. To recover access, **stop the center**, run `acktier-server reset-password` locally with the same `-data`, then restart. A running center holds an exclusive SQLite lock. The console and management API use the separate `-admin-listen` listener, which defaults to loopback. Use an SSH tunnel or explicitly configure an HTTPS management listener for remote access.

Choose **Center-managed signing** to initialize the default mode. Create an enrollment code and give it to the device together with the node control URL through a trusted channel. Newly issued managed codes carry the owner's public pin and minimum authorization version. The device can submit its request without a separate `trust.json` and waits for you to approve it by publishing a signed policy draft. The trust file remains available for older codes. Use the steps below to choose **Trusted node** instead.

New networks use `10.77.77.0/24` through `10.77.253.0/24` and a randomly generated IPv6 ULA subnet. The console fills the IPv4 `/24`s in order and reserves `10.77.77.53` and `::53` for MagicDNS. For the first IPv4 subnet the allocator prefers matching suffixes (e.g. `.23` and `::23`); otherwise it picks a free IPv6 address in the automatic pool. A signed authorization supports up to 512 members.

`10.77.254.0/24` and `10.77.255.0/24` are reserved for a future official relay service shared across networks. The reservation does not enable a relay. The existing center and peer relays serve their own owner network.

Keep a persistent `-data` path in production. Running with `-data=` uses memory storage and requires fresh initialization on each start.

## Trusted node mode

1. In `/admin/`, choose **Trusted node (Read-only center)** and generate a pairing code. The center waits for one trusted node, and ordinary device registration remains closed. Until a signer is bound, **Cancel pairing and choose again** invalidates the pending code and returns to signing mode selection.
2. On the selected node, run `acktierd trusted-node pair --server https://mesh.example.com:8443` using the normal center control URL. Paste the one-time code at its prompt. The node creates a local key, proves possession in response to a fresh challenge, and submits an initial signed deny-all policy. Pairing completes once; generating a new code while waiting invalidates the old code.
3. The console switches to a read-only view. On the trusted node, use `trusted-node key-create` to issue enrollment keys and `trusted-node requests` to inspect pending devices. Verify each device's public key independently. Edit `./data/trusted-node/policy.json` and run `trusted-node apply` to compile, sign and submit it directly. Supply `--server` to administrative commands if using a non-default address, `--tls-ca` for a private CA, and `--dir` if you chose a custom local directory.
4. Give new devices `trust.json` **directly from the trusted node** over an independent trusted channel. Back up the trusted node's private directory, including its signer and signing version. The center cannot replace the signer.

The desktop follows pairing with `acktierd trusted-node join-local`, using the same signer and center and the local daemon's state file. It adds the local device's separate transport public key to the signed membership, verifies enrollment, and only then starts the daemon. The standalone `pair` command can still provision a signing-only host.

### Automatic renewal

The signing process checks at startup and every 10 minutes. When the active authorization has at most 48 hours left, it signs the same policy with a new version and the default seven-day lifetime. The center verifies it and pushes a full signed snapshot over the normal NetMap stream. A node that reconnects receives the latest snapshot. A live, consecutive renewal preserves established sessions.

- On OpenWrt, LuCI pairing starts the signer under procd, enrolls the router itself, and starts the VPN after enrollment succeeds. If local enrollment fails, use **Restart service** to retry without another pairing code. Stopping the VPN leaves the signer running.
- `acktierd daemon` looks for `trusted-node` next to its state file, or accepts `--trusted-dir`. Run it under the account that owns the signing directory. On a signing-only host or when the VPN daemon runs under another account, run `acktierd trusted-node watch --dir PATH` as the signer. It uses the saved pairing URL; `--server` is a fallback for older signing directories. Pass `--tls-ca` for a private CA. The running process handles the timing and retry; no cron job is needed.
- A temporary upload failure leaves a pending renewal on disk so the signer can safely retry. `trusted-node renew` is available for immediate renewal or to retry a pending upload without waiting for the next scheduled check. If the signer stays offline past expiry, renewing later restores authorization but cannot avoid the outage.

### Submit a join request

Obtain `trust.json` independently and verify the public key with the owner. Generate or display the node key on the node.

```bash
acktierd node-key --state ./data/nas.json
```

Start the daemon with that same state file and submit a request.

```bash
acktierd -state ./data/nas.json -owner-trust ./trust.json -tun memory -upnp=false -lan-discovery=false
acktierd up --server http://127.0.0.1:8080 --auth-key "<PRE_AUTH_KEY>" --hostname nas
```

Use an enrollment key issued by the selected signing authority. It permits submitting a join request. The node saves its coordination token for its next registration. The TUN address, peer keys, ACL, and routes are installed only once signed approval is available.

Both center-managed and trusted-node modes accept requests without an enrollment code by default. With the standard `acktierd up` command, provision the selected owner's `trust.json`, then omit `--auth-key` or leave the code field blank. `trust.json` contains the owner's public verification key and minimum authorization version; it contains no enrollment code or private key.

#### Submit only, without activating the node

The center can accept a pending request before the node has pinned the owner's trust. An integration can fetch `GET /api/v1/node/register/challenge` over HTTPS and submit `POST /api/v1/node/register` with the returned network ID and a keyless proof of possession of the node's existing machine and node keys. The network ID in the challenge scopes the request; it does not establish trust in the owner. Keep the original node state and save the returned coordination token only for that HTTPS origin.

An accepted request still needs the owner's signed approval and does not grant an overlay address, routes, or data-plane access. Unapproved requests expire after 24 hours. Before enabling the node, provision the owner's verified trust and reuse the original state. The v0.1.1 `acktierd up` command checks for owner trust before it sends the request, so a center address alone is insufficient for that command. An integration using the existing request endpoints does not need to rebuild or upgrade the center or node daemon.

### Review and publish policy

Treat join requests as **unverified information supplied by the center**. Confirm each device's public key from the node or another trusted channel before signing. The owner can prepare or export a full `policy.json` like the following, with both placeholders replaced by verified keys.

```json
{
  "overlay": {
    "ipv4Pool": "10.77.77.0/24",
    "ipv6Pool": "fd4a:9d2e:7c81:77::/64",
    "ipv4LastSubnet": "10.77.253.0"
  },
  "autoIPv6": true,
  "members": [
    {"id": 1, "name": "laptop", "nodeKey": "<LAPTOP_PUBLIC_KEY>", "ipv4": "10.77.77.1", "ipv6": "fd4a:9d2e:7c81:77::1"},
    {"id": 2, "name": "nas", "nodeKey": "<NAS_PUBLIC_KEY>", "ipv4": "10.77.77.2", "ipv6": "fd4a:9d2e:7c81:77::2"}
  ],
  "acl": {
    "acls": [{"action": "accept", "proto": "tcp", "src": ["node:1"], "dst": ["node:2:443"]}]
  },
  "dns": {"enableMagicDNS": true, "magicDNSSuffix": "ack.internal"}
}
```

- Use the pools from your own `trust.json` or the exported draft; the IPv6 prefix shown above is an example. Clients install host routes for authorized peers and the reserved DNS addresses, as well as explicitly approved subnet or exit routes. See `acktierd status` if a LAN or VPN route conflicts with the overlay.
- New networks enable `autoIPv6` for new members reporting IPv6 support. Automatic assignments come from the first `/118` of a randomly generated ULA `/64`. Changing the preference does not renumber members. Existing policies with the field absent or false remain IPv4-only for automatic assignments.
- To expand an existing `10.77.77.0/24` network, upgrade the center, signer and nodes first. Add `ipv4LastSubnet` as shown above to the exported policy, keep its current IPv6 pool and member addresses, then sign and publish it. Networks without the new field retain their current pools.
- To renumber a network, issue a new signed policy containing `overlay`, updated member addresses, and any address literals used in ACLs or host aliases.
- The signed snapshot assigns `id`, `name`, virtual addresses, and `nodeKey`. `ipv6`, `tags`, and `routes` are optional. To authorize an exit, include `0.0.0.0/0` or `::/0` in the node's `routes` and configure the ACL. Each client selects its exit node separately. An empty ACL denies application traffic by default.
- For IPv4 NAT probing, set `stunAddr` and `stunAltAddr` to literal IPv4 and port pairs in the signed policy. NetCheck measures the node's UDP mapping and inbound filtering. Two UDP ports on one public IP can reveal destination-dependent mapping or source-port filtering. The cone subtypes require a second public IPv4 and distinct ports: bind `-stun` and `-stun-alt` to their respective local IPv4 addresses, set `-stun-alt-public-host` to the second public IP, and allow UDP on both ports on the first IP and the alternate port on the second IP. The center opens the port-only test listener automatically.
- The node connects to the center relay at its locally configured control address. A NetMap cannot redirect relay tokens to an alternate host.
- Each issuance replaces the **complete authorization**. To revoke a member, remove it. For key rotation, the node generates a key with a new state file and submits a request. After verifying it, the owner replaces the old public key and can keep the signed address. Reissue after ACL, DNS, or route changes and for renewal.

Publish from the console in managed mode, or run `acktierd trusted-node apply --server https://mesh.example.com:8443` in trusted-node mode. After first approval, run `acktierd up` again. Online devices receive and verify newer snapshots independently. A pure renewal of a live, consecutive version keeps established sessions; policy changes reset the previous authorization state. Use the latest provisioned `trust.json` for new devices.

## Protocol and persistence

- **Authorization.** The snapshot includes the network ID (SHA-256 fingerprint of the owner public key), version, expiry, full member list, the packet filter compiled by the owner CLI, and DNS and STUN settings. Ed25519 signs raw JSON bytes with an AckTier-specific prefix. The wire payload and signature are Base64, and verification uses the original bytes.
- **Connection hints.** The center distributes the same signed snapshot plus candidates and observations such as link quality. Nodes use hints only for keys listed in the signed snapshot. They disregard unsigned authorization fields. `NetMap.Revision` tracks stream synchronization independently of the owner version.
- **Rollback protection.** Before installing policy, the node persists the verified version and digest. It enforces the configured minimum version and rejects older snapshots and different content under the same version. Both registration and streamed NetMaps require the same verification.
- **Trusted-node API.** `/api/v1/trusted-node/*` uses the node listener. Every privileged request proves possession of the sole pinned key with a short-lived challenge bound to the method, path, and body digest. The center also independently verifies each signed policy. Web and delegated controller credentials confer no write privileges in this mode.
- **Web sign-in and setup.** Console sessions expire and browser forms use cross-site request protection. Initial binding succeeds once. Provision the initial trust file on nodes through an independent channel.
- **Storage.** The center uses SQLite for public keys, signed snapshots and versions, requests, nodes, password hashes, drafts, delegation, and audit. Node state and the owner directory stay in their original locations. Enrollment keys and node tokens are stored as validation digests.

## Center storage and backups

- The first run creates `./data/center/server.sqlite`. Use `-data /path/to/private/server.sqlite` to change the path. Use `-data=` only for temporary tests.
- Store the database in a **local private directory controlled by the service account**. On Unix, directories and files default to `0700` and `0600`. On Windows, only the service account, SYSTEM, and Administrators may access the directory and its files. Startup creates a missing final directory and preserves the permissions of existing directories. Give each center an exclusive local database.
- Stop the center to back up its database. Keep any SQLite journal files with it for recovery. Back up the signer on the host that holds it and keep its latest version.

You can change the password while signed in. If it is forgotten, stop the center, run `acktier-server reset-password` on the host, and restart it. Supply the same `-data` for a custom path. Supply a replacement via `-admin-password-file` or use the generated password written to the private credentials file.

## Outages, compromise, and recovery

- **Trusted node offline.** Existing authorizations remain valid until their expiry and control lease permit. Only the trusted node can issue changes or renew them, and its renewal process must run to distribute a new authorization. The default signing lifetime is seven days.
- **Center unavailable.** Existing reachable peer links continue until the control lease expires (four hours by default) or the signed authorization expires, whichever is earlier. Heartbeats cannot extend the signature expiry. A center `401` or `403` denies coordination only. Signed policy governs revocation.
- **Center compromised.** The center can block connections, withhold updates, and observe network metadata. Key replacement and ACL grants require the owner's signature. A received signed revocation applies immediately. An authorization withheld by the center expires at its signed deadline. Protect sensitive services with independent application authentication.
- **Recovery.** A lost signer that cannot be recovered requires a new network trust root and reprovisioning devices. There is no center-side signer replacement in trusted-node mode.
