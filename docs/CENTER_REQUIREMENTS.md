# AckTier center requirements and acceptance criteria

This document defines the center's development requirements and acceptance criteria. See [deployment and storage](OWNER_CONTROL.md#center-storage-and-backups) for database paths, backups, and local password resets. The management listener defaults to loopback.

## 1. Responsibilities and permissions

`acktier-server` coordinates nodes, distributes signed authorizations, provides STUN and relaying, and hosts the console. Initialization selects either default center-managed signing or exactly one trusted node.

| Role | Responsibilities | Limits |
| --- | --- | --- |
| Center Web administrator | Choose signing mode during setup; manage and sign policy in center-managed mode | Trusted-node mode allows only viewing network status and policy. Server-side authorization rejects network writes. |
| Trusted node | Pair online, then administer enrollment and sign policy locally | Exactly one pinned Ed25519 key. All privileged requests prove possession; the key stays on the node. |
| Node, including an approved member | Submit requests with an enrollment key, register and report with its node credential, receive NetMaps, and verify signed policy locally | Node credentials authorize node operations only. |
| Center service | Verify, persist and distribute signed snapshots; maintain connection hints | The center holds a signer only in center-managed mode. Membership, keys, ACL, routes, and validity always require a valid policy signature. |

The Web password, controller API credential, enrollment key, and node token have distinct purposes. Node registration, IP addresses, and signed member keys confer no management privileges.

## 2. Startup, network separation, and sign-in

- **Separate listener.** By default, serve `/admin/` only on loopback at `127.0.0.1:8081`. The node listener does not serve the console or `/api/v1/admin/*`. The distinct `/api/v1/trusted-node/*` routes require trusted-node proof and HTTPS outside loopback.
- **Remote access.** Operators can reach the loopback console with an SSH tunnel. Direct remote management requires an explicit listen address and HTTPS. Bind to a restricted management network where possible. Allowing plaintext node traffic for lab testing leaves HTTPS mandatory for remote administration.
- **Dedicated administrator password.** Use a password set locally during deployment or generated into a private credentials file. Each center stores a salted Argon2id hash. A local reset requires the service to stop and invalidates prior sessions on restart. A Web password change invalidates other sessions immediately. Keep passwords out of URLs, logs, and node configuration.
- **Session security.** Enforce permissions on the server. Use random session IDs with sign-out and expiry. Use `HttpOnly`, a suitable `SameSite` policy, and `Secure` over HTTPS. State changes require CSRF and same-origin checks. Limit sign-in attempts and request sizes, deny embedding, disable caching for sensitive responses, and omit submitted credentials from errors.
- **Setup before binding.** Authenticated administrators can use the setup wizard and health checks can report setup pending. Registration, heartbeats, NetMaps, and relaying require a bound owner.

## 3. Signing mode and trusted-node pairing

1. Default to center-managed signing. For trusted-node mode, generate an expiring one-time pairing code and persist a waiting state without admitting ordinary nodes.
2. The selected node submits an initial signed policy and signs a fresh challenge over the exact request. Commit the first valid public key and policy together, consuming the pairing code. Never let the center console replace the key.
3. Provision each member with the trusted node public key through an independent trusted channel. Its transport `NodeKey` is distinct from the policy-signing key.
4. Trusted-node administration requires a short-lived, single-use challenge bound to the network, HTTP method, request target and body digest. Disable Web and delegated administration writes in this mode. Policy signatures and API proofs use separate signature domains.

## 4. Console pages and workflows

| Page | Required behavior |
| --- | --- |
| Sign-in and setup | Authenticate with the dedicated password. Show the default managed option and the trusted-node option. Distinguish waiting for a trusted node, paired read-only mode, and failures. |
| Overview | Show the network fingerprint, active authorization version and expiry, draft and request counts, signed membership, reporting times, and relay status. Distinguish root binding, signature state, and online presence. |
| Join requests | Search and paginate. Show name, OS, node public key, latest report, transports, and advertised subnets. Provide an action to add a verified request to a draft. |
| Node details | Compare **signed identity** (name, addresses, tags, approved subnets and exits) with **node reports** (listeners, candidates, advertised routes, and latest report). Identify missing, offline, revoked, and expired states and allow importing an inventory for review. |
| ACL and policy | Use a rule table and forms to add, edit, reorder, and delete rules. Show source, destination, protocol, ports, and action. Support importing and editing ACL or complete policy JSON, comparing with active policy, and exporting for signing. |
| Publish authorization | Sign a reviewed draft in managed mode, show version, expiry, change summary, history, and specific rejections. Trusted-node mode displays committed policy without offering publication or rollback controls. |
| Credentials and audit | Create expiration-limited enrollment keys, with single use by default. Show the plaintext once, then display only the note, expiry, and use status. Support revocation and show controller delegation and audit events. |

Use real lists, details, upload checks, empty states, and errors. Forms must work from the keyboard and tables must fit small screens. A server-rendered fallback for basic administration is optional. Audit at least the timestamp, actor, action, target, result, and relevant version or digest. Keep passwords, private keys, cookies, and plaintext enrollment keys out of audit records.

### 4.1 Transports, ports, and capabilities

During registration and authenticated heartbeats, nodes report enabled `udp`, `tcp`, `hy2`, or `anytls` transports, bind ports, external IP and port candidates, and advertised routes. The console can also import an inventory attached to a specific node public key. Preview it before saving. Display reports and imports side by side with their update times.

An omitted `advertisedRoutes` field leaves the previous report unchanged; `[]` withdraws all advertised routes. Neither changes signed route approvals. An already authenticated node saving metadata can send `Prefer: return=minimal` on registration and accept `204 No Content`; older centers return the usual `200` registration response. First enrollment still needs the response containing its node token and initial map.

| Concept | Example | Use |
| --- | --- | --- |
| Transport listener | HY2 `41000/udp` or AnyTLS `443/tcp` | Describes how the node listens for transport connections. |
| Candidate address | `203.0.113.15:45000` over UDP | Suggests a dial target. NAT may map a different external port. |
| ACL service port | `node:2:8443` over TCP | Grants overlay service access through signed policy. |

Validate the supported protocols, ports `1–65535`, literal IPs, IPv6 format, and limits on addresses and CIDRs. Inventory uploads are for review only. Keep probing, firewall changes, route approvals, and ACL grants out of the import flow. NetMaps use the existing bounded reporting path. Nodes may update their own inventory only.

### 4.2 Draft, sign, and activate ACL policy

1. Edit the selected draft through forms, import standalone ACL JSON, or upload a complete `policy.json` with `members`, `acl`, DNS, routes, and optional STUN settings. Rules use first match. Require an explicit save, preserve the signed base version, and keep members, DNS, and routes when editing ACL only. Saving a draft leaves active policy unchanged.
2. Validate the schema, actions, selectors, protocol, ports, groups, host aliases, routes, and member conflicts. Trust selectors require authorized identities. Preview broad grants, unknown nodes, removals, and default denial. Match application ports with TCP or UDP. HY2 and AnyTLS are peer transports.
3. Managed mode signs and publishes the reviewed draft. Trusted-node mode edits policy on the node and uses `acktierd trusted-node apply` to sign and submit it in one operation.
4. Verify the original signed bytes, pinned signature, network ID, expiry, version, and digest. Reject earlier versions, conflicting content at the same version, bad signatures, expiry, and malformed snapshots.
5. Distribute only committed snapshots. Nodes verify and persist the version locally before applying membership, ACL, DNS, routes, or revocations. If the trusted node is offline, the center cannot issue changes.

## 5. SQLite persistence

**SQLite is the center's persistent state store.** It is created on first run. Node state and the signing directory remain on their respective devices. Use `-data=` for a temporary in-memory store. Keep cross-platform build support.

| Data | Minimum requirements |
| --- | --- |
| Owner binding, admin password, and delegation | One owner root with its minimum authorization version, password hash, and the selected controller's management key or certificate state |
| Nodes, requests, and capabilities | Stable IDs, public keys, state, and node token digests. Distinguish requests, signed members, reported inventory, and imported inventory. |
| Enrollment keys | Digest, purpose, expiry, use count, and revocation marker |
| Drafts and policy | Draft revision and base version, validation state, original signed payload bytes, signature, digest, version, expiry, and active pointer |
| Audit | Time-queryable key operation records |

- Define unique constraints and indexes. Commit owner binding, enrollment key consumption with node registration, signed version advancement, and revocation with audit atomically. Update in-memory or published state after commit. Heartbeats write only relevant records.
- Restrict the database, journals, WAL, and backups to the center service account and authorized operators. Use locking and timeouts for a single center process. Use a consistent SQLite backup method or stop the center before copying files.
- Report database read or commit errors and preserve the existing state. On restart, reverify the active snapshot and signed history and enforce the signed high-water mark.

## 6. Interface boundaries and acceptance

Retain `/api/v1/node/register`, `/api/v1/node/heartbeat`, `/api/v1/node/map/stream`, and `/relay`. Browser sessions use the console routes beneath `/admin/`. Controllers use separately authenticated `/api/v1/admin/` endpoints. The two surfaces can share implementation code while using separate credentials. Owner signatures govern changes that legacy `acl set`, `route approve`, and `rekey` commands once applied directly. Keep other nodes' information, uploaded content, and secrets out of request and authentication errors.

| Check | Pass condition |
| --- | --- |
| Default isolation | Loopback limits Web access. The node port serves no management routes. Remote Web administration requires explicit TLS configuration. |
| Passwords | Valid credentials can sign in and out. Missing, wrong, or expired credentials and cross-site posts fail. Local reset invalidates old sessions and keeps secrets out of logs. |
| First setup | An empty database starts with node registration, heartbeat, streams, and relaying paused. Explicit binding enables them. Private keys and repeated or racing binds fail. Restart preserves the binding. |
| Permission separation | With delegation enabled, the selected controller can use its credential. Members, enrollment keys, node tokens, Web passwords, and sessions cannot authenticate to its API. Revocation takes effect immediately. |
| Capability inventory | Test nodes report at least two transports and ports and can update them in heartbeats. The UI previews and displays valid imports and rejects invalid files. ACL and routes remain governed by the signed policy. |
| ACL workflow | Upload and preview rules, export for local signing, and publish. Verify a draft alone has no data-plane effect and the signed version applies. Tampered, foreign, expired, and rollback snapshots fail. |
| Persistence | Restarting preserves binding, nodes, drafts, signatures, and counts. Faults leave transactions intact. Only one submission can consume a single-use key. Offline password reset requires the database lock. |
| End to end | Exercise sign-in, binding, capability import, policy upload, and publication in a browser. Two memory TUN nodes can submit requests, verify the signed policy, communicate, and lose access upon revocation. The owner can go offline between signing operations. |

From the repository root, run `go test -count=1 ./...`, `go test -race -count=1 ./...`, and `go build ./cmd/...`. See the [owner architecture](OWNER_CONTROL.md) and [project plan](PROJECT_PLAN.md).

Run the browser regression with Node.js 22 or later and Chrome or Chromium.

```bash
go build -o bin/ ./cmd/...
node scripts/check-admin-browser.mjs bin /path/to/chrome
```
