# Embedding the AckTier client

Build the ESM package from this directory with `npm ci` and `npm run build:embed`. Use `npm pack` to create a tarball that the host can install. The package uses the host’s Vue 3.5 runtime and does not mount anything on import. `npm run build` still produces the standalone LuCI bundle.

```js
import { h, reactive } from 'vue';
import { mountAckTierClient } from '@ackwrap/acktier-client';
import '@ackwrap/acktier-client/style.css';

const bridge = {
  capabilities: reactive({ policy: 'host', advertiseRoutes: false }),
  overview: () => nodeApi.overview(), // { daemonRunning, status, mesh }
  ping: (target, timeoutMs) => nodeApi.ping(target, timeoutMs),
  netcheck: () => nodeApi.netcheck(),
  dns: (name) => nodeApi.lookupMagicDNS(name),
  configuration: {
    groups: [{ label: 'Node', fields: [{ key: 'hostname', label: 'Hostname' }] }],
    load: () => hostConfig.load(),
    save: (values) => hostConfig.save(values),
  },
  restart: () => nodeApi.restart(),
  logs: (maxLines) => hostLogs.tail(maxLines).then((logs) => ({ logs })),
};

const app = mountAckTierClient(document.getElementById('acktier'), {
  bridge,
  policy: ({ refresh }) => h(ExistingCenterPolicy, { onPublished: refresh }),
});
// Call app.unmount() when the host removes the view.
```

In an existing Vue application, import `AckTierClient` instead and pass `:bridge="bridge"` with a `#policy="{ refresh }"` slot. The slot also receives `bridge`, `status`, `locale`, and `messages`. `messages` and the TypeScript types (including `AckTierBridge`, `ClientCapabilities`, and the config schema) are exported from the same package. Import the component stylesheet separately; for a Shadow DOM mount, load it inside that shadow root. The embedded client has no theme switch. Keep one bridge per mount and use reactive capabilities for permission changes.

- `overview()` is required. For a connected node, provide `status.networkAuthorized` explicitly and map the SDK status and peers to `NodeStatus`. Omit sensitive mesh and identity data when the session is not allowed to read it.
- An optional operation is available when its method exists and its capability is not `false`. `policy: false` hides even a supplied slot. `policy: 'trusted-node'` selects the built-in editor after pairing; Ackwrap uses its own slot. A slot does not grant backend privileges.
- `setExitNode(name, allowLanAccess, exitBypass?)` selects an exit. Pass `undefined` for `name` to keep the pinned exit when retrying or updating settings, and `''` to clear it. Omitted bypass preserves the list; `[]` clears it. Local link controls require `setPeerTransport`.
- `status.exitNode` is the display label and can change after a rename or address change. Provide `status.exitNodePublicKey` when an exit is pinned so retries can confirm the same identity. Saving LAN or bypass settings does not require active system exit routes.
- To offer the protection selector, implement `setExitProtection(expectedExit, blockDirectBypass, exitNoFallback)`. Reject a mismatched current exit before changing either flag. This operation never selects an exit or changes LAN access.
- The settings form loads and saves only fields declared in the host schema. Mark a subnet field with `capability: 'advertiseRoutes'` and set `capabilities.advertiseRoutes: true` to enable it. Omit `save` for read-only settings. JSON backup/restore is opt-in (`backup: true`); enable it only if the displayed configuration may be exported.
- Optional operations can throw or return `{ error: 'reason' }`. Capability flags control visibility; the bridge/backend must still enforce permissions on each read and write.
