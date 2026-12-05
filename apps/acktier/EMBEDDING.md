# AckTier Flutter toolkit

Embed the AckTier node workbench or individual management pages in an existing
Flutter app. Use Flutter 3.50 (Dart 3.14) or newer on Windows, Linux, macOS,
Android, or iOS.

## Install

Extract `acktier_app-0.1.0+1.zip` into the host project, then add the extracted
package to the host's `pubspec.yaml`:

```yaml
dependencies:
  acktier_app:
    path: third_party/acktier_app-0.1.0+1

flutter:
  uses-material-design: true
```

Adjust the path to the extraction directory, then run `flutter pub get` from
the host. From an AckTier checkout, you can also use `apps/acktier` directly as
the dependency path. The packaged variant omits the standalone runner, desktop
window and tray integration, and the Android and iOS VPN runners.

Import only the public entry point. Mount widgets within the host's Material
app; they use its theme and locale. Use `ackTierTheme` if you want the
standalone client's styling in both `theme` and `darkTheme`. To enable the
Chinese copy, include `Locale('zh')` with `Locale('en')` in your app's
`supportedLocales` and configure the Material localization delegates.

```dart
import 'package:acktier_app/acktier.dart';

// Inside a desktop host:
LocalNodeConsole(
  client: desktopBackend,
  capabilities: const {NodeCapability.nodes, NodeCapability.ping},
  configBuilder: (context, status) => HostNodeSettings(status: status),
);

// Inside a mobile host:
MobileNodePage(
  backend: mobileBackend,
  vpn: existingSystemVpn,
  capabilities: const {NodeCapability.nodes, NodeCapability.ping},
);
```

## Implement the host interfaces

- **Desktop:** Extend `LocalNodeBackend` or use `LocalNodeClient` to connect to
  an existing `acktierd` LocalAPI. Dispose the client with `close()` when the
  host no longer needs it. Provide `status()` with the daemon-shaped snapshot,
  including `state` and `networkAuthorized`; add operations according to your
  `NodeCapability` set. For push updates, `watch()` emits an initial
  `{'type': 'snapshot', 'status': ..., 'mesh': ..., 'logs': ...}` and later
  snapshots or `{'type': 'log', 'log': ...}` events. Without `watch()`, the
  console polls `status()`. Leave `runtime` unset when the host owns the node
  lifecycle and put host settings in `configBuilder`.
- **Mobile:** Implement `MobileNodeBackend.invokeStatus('status')` with the
  `ready`, `running`, `connected`, `authorized`, and optional `interface`,
  `nodeStatus`, and enrollment fields. When connected, use `interface.ipv4`
  for the VPN address (for example, `192.0.2.10/32`) and `nodeStatus` for the
  live node snapshot. Implement the RPCs you advertise, such as `ping`,
  `netcheck`, `dns`, `roam`, or `setPeerTransport`. Supply `MobileVpnControl`
  to delegate explicit Connect and Disconnect actions to the host's system VPN.
  `MobileVpnBridge` is a Dart adapter for hosts that already implement the
  AckTier native method-channel contract.
- **Policy:** Use `policyBuilder` for a host's own policy view, or mount
  `TrustedAclStudio` with a `TrustedNodeIdentity` and `TrustedNodeDriver`.
  Implement `TrustedNodeValidityDriver` to enable the 24h, 7d, and 30d choices.
  `MobileTrustedNode` maps these operations onto an AckTier-compatible mobile RPC
  backend. Host backends must enforce authorization and retain ownership of
  pairing, signing keys, and draft publication.
- **Individual pages:** Compose `LocalNodeOverview`, `MobileNodeOverview`,
  `TopologyPreview`, `LocalNodePeersTab`, `MobilePeersTab`,
  `LocalNodeDiagnosticsTab`, `MobileDiagnosticsTab`, `LocalNodeConfigTab`,
  `MobileConfigTab`, `LocalNodeLogsTab`, or `StudioAclTab` in your own navigation.
  The mobile workbench also accepts `topologyBuilder` and `logsBuilder`.

## Example and packaging

The `example/` app mounts the two workbenches in its own `MaterialApp` with
test data. It makes no network calls and does not open a real VPN. In that
directory, run `flutter pub get` and `flutter test` to verify both workbenches.
To run it on a device, use `example/lib/main.dart` in a Flutter host with its
normal platform runners and the dependency above.

From the AckTier repository root, generate the versioned ZIP with Python 3.9
or newer:

```sh
python scripts/package_flutter_toolkit.py
```

The output goes to `dist/`. Use `--output` to choose another directory. The ZIP
is a Flutter source dependency for direct distribution.
