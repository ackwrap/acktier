# AckTier app

An early native Flutter management client for Windows, macOS, Linux, Android, and iOS. Desktop styling follows the AckTier OpenWrt frontend; all five platforms share the management screens and forms. Navigation uses a top bar on wide windows and a bottom bar on narrow ones.

## Connect

- **Center administration:** Enter the center's Web admin URL (`-admin-listen`) and administrator password. Use HTTPS outside loopback. The app uses the existing session and CSRF APIs; credentials are not persisted. Center-managed mode supports setup, overview, device approval and removal through drafts, enrollment codes, policy drafting and publication, and audit. In trusted-node mode the center shows the read-only overview and audit.
- **Trusted node (desktop & mobile):** Open **Config → Pair this node** on the signing device (Windows, macOS, Linux, Android, or iOS), or choose **Pair on this device** directly from initial center setup. AckTier carries over the node control URL (`-listen`) and pairing code, generates and stores the Ed25519 signing key in the device's private directory, enrolls the local node profile, and unlocks **Policy and ACL**. From **Policy and ACL**, approve devices (as draft edits or one-step **Approve & publish now**), issue enrollment codes or one-paste client invites, copy/export `trust.json`, monitor lease expiry, and renew or publish signed policy.
- **Local daemon (desktop):** Choose **Join network** first, or click **Paste invite** to populate the control URL, enrollment code, and `trust.json` in one step. Center-managed codes include embedded trust automatically; for standalone codes, drop, choose, or paste `trust.json` from the clipboard. While waiting for owner approval, AckTier displays this device's segmented public key for out-of-band verification and automatically polls for approval in the background (with optional auto-start of `acktierd` once approved). Mesh data appears only with active authorization; the system tray shows live connection status, quick IP copy, and daemon controls.

- **Android and iOS nodes:** Use the bottom navigation cockpit (**Overview**, **Nodes**, **Diagnostics**, **Config**, plus **Policy** when paired as a trusted node). Paste a client invite or enter the center's node control URL and enrollment code, choose or paste `trust.json` if needed, verify this device's public key during approval, and select **Connect VPN**. Once connected, inspect live peers, direct/relay paths, RTT, and traffic, run peer **Ping**, **NetCheck**, **MagicDNS** lookups, and **Roam refresh**, and customize persistent theme and language preferences. AckTier routes peer addresses and explicitly approved subnets without installing a default exit route or changing system DNS.

The macOS runner targets direct distribution so it can invoke the installed Go CLI and use a signing directory outside the app container.

Launching the desktop app again restores the existing window, including when it is hidden in the tray.

## Embed in an existing Flutter app

Add `apps/acktier` as a Flutter dependency and import `package:acktier_app/acktier.dart`.
Mount the workbenches inside the host's existing app; they use its Material theme
and do not start an app, window, or tray of their own.

```dart
LocalNodeConsole(
  client: desktopBackend,
  capabilities: const {NodeCapability.nodes, NodeCapability.ping, NodeCapability.dns},
  configBuilder: (context, status) => HostNodeSettings(status: status),
);

MobileNodePage(
  backend: mobileBackend,
  vpn: existingSystemVpn,
  capabilities: const {NodeCapability.nodes, NodeCapability.ping, NodeCapability.netCheck},
);
```

- Implement `LocalNodeBackend` for the host's desktop node API. `status()` is
  required; implement the operations you advertise. If `watch()` is unavailable,
  the workbench polls `status()` instead. For live updates, emit an initial
  `{'type': 'snapshot', 'status': ..., 'mesh': ..., 'logs': ...}` followed by
  snapshots or `{'type': 'log', 'log': ...}` events. Only the standalone app
  supplies its daemon process adapter. Embedded hosts normally leave `runtime`
  unset and put their own administration controls in `configBuilder`.
- On mobile, `MobileNodeBackend.invokeStatus('status')` supplies the platform
  snapshot (`ready`, `running`, `connected`, `authorized`, `nodeStatus`, and
  optional enrollment details). Implement only the RPCs used by declared
  features: `ping`, `netcheck`, `dns`, `roam`, `setPeerTransport`, and any
  supported configuration or trusted-policy operations. `MobileVpnControl`
  is optional; its `connect()` and `disconnect()` delegate to the host's
  existing system VPN, and are called only by explicit user actions.
- Both workbenches accept `policyBuilder` so a host can use its existing center
  policy view. On mobile, `topologyBuilder` and `logsBuilder` add their tabs
  only when the host provides them. For individual pages, use `LocalNodeOverview`, `MobileNodeOverview`,
  `TopologyPreview`, `LocalNodePeersTab`, `MobilePeersTab`, `StudioAclTab`,
  `TrustedAclStudio`, `LocalNodeDiagnosticsTab`, `MobileDiagnosticsTab`,
  `LocalNodeConfigTab`, `MobileConfigTab`, and `LocalNodeLogsTab`. The standalone
  config page accepts callbacks for process management; hosts can supply a
  narrower config view instead.

## Develop

Use Flutter 3.50.1 stable (Dart 3.14) or a compatible newer SDK. Run this in `apps/acktier`:

```sh
flutter pub get
flutter analyze
flutter test
flutter run -d windows
```

Use `linux`, `macos`, or the ID from `flutter devices` in place of `windows`. Windows requires Visual Studio Build Tools with the C++ toolchain, CMake integration and a Windows SDK. Linux requires Clang, CMake, Ninja, pkg-config, GTK 3, X11, Xi and C++ standard library headers. For a visible Linux tray icon the desktop panel must support StatusNotifierItem (GNOME uses the AppIndicator extension). Build macOS and iOS on a Mac with Xcode and use the Android SDK for Android builds.

Android APK builds compile the embedded Go core with the configured Android NDK. Put Go 1.27.4 or newer on `PATH`. To use an already-installed compatible NDK, set `ORG_GRADLE_PROJECT_ackTierNdkVersion` to its exact revision before running `flutter build apk`.

iOS builds require iOS 15 or later and compile the same Go core for `Runner` and the embedded `PacketTunnel` extension. Put Go 1.27.4 or newer on the Xcode build path, or set the `ACKTIER_GO` build setting to its executable. Run `flutter build ios --no-codesign` to check compilation without provisioning. For a device build, select the same Apple Developer team for both targets in `ios/Runner.xcworkspace`. Register both bundle IDs with the **Network Extensions** capability and enable the same **App Groups** identifier on each provisioning profile. To use your own IDs, set `ACKTIER_IOS_BUNDLE_ID` and `ACKTIER_VPN_APP_GROUP` in `ios/VPN/BuildSettings.xcconfig`. Verify VPN consent and packet forwarding on an iPhone or iPad.

For live integration tests, build `acktier-server` and `acktierd` from the Go module root. Start two fresh centers on loopback with separate state paths and the same test administrator password. They must start unconfigured; the tests write policy and enrollment state. Set these variables before running `flutter test`:

- `ACKTIER_TEST_BIN`: directory containing the Go binaries.
- `ACKTIER_TEST_MANAGED_ADMIN`: first center's administration URL.
- `ACKTIER_TEST_MANAGED_NODE`: first center's node control URL.
- `ACKTIER_TEST_TRUSTED_ADMIN`: second center's administration URL.
- `ACKTIER_TEST_TRUSTED_NODE`: second center's node control URL.
- `ACKTIER_TEST_PASSWORD`: password configured for both disposable centers.
