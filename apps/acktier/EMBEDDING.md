# AckTier Flutter toolkit

Embed the AckTier node workbench or individual management pages in an existing
Flutter app. Use Flutter 3.50 (Dart 3.14) or newer on Windows, Linux, macOS,
Android, or iOS.

## Install

Extract `acktier_app-0.2.7+11.zip` into the host project, then add the extracted
package to the host's `pubspec.yaml`:

```yaml
dependencies:
  acktier_app:
    path: third_party/acktier_app-0.2.7+11

flutter:
  uses-material-design: true
```

Adjust the path to the extraction directory, then run `flutter pub get` from
the host. From an AckTier checkout, you can also use `apps/acktier` directly as
the dependency path. The packaged variant omits the standalone runner, desktop
window and tray integration, and the Android and iOS VPN runners.

Import only the public entry point. Mount widgets within the host's Material
app; they use its theme and locale. Use `ackTierTheme` if you want the
standalone client's styling in both `theme` and `darkTheme`.

To match the host appearance, pass a `CockpitPalette` via the optional
`palette` argument of `ackTierTheme`. Wrap the workbench in
`CockpitCardSurface` to decorate the transparent Material cards with a
host surface. Omitting these options retains the standalone theme.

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

### Let the host size the workbench

Wrap one page or a subtree containing multiple pages. `double.infinity` removes
the standalone width cap; the cards use the **parent's available width**, even
in a narrow pane on a wide screen. `EdgeInsets.zero` leaves the outer spacing
to the host. A finite `maxWidth` caps the centered content inside the padding.
Omit either setting to keep its responsive default, or omit the wrapper for
the standalone layout.

```dart
import 'package:acktier_app/acktier.dart';
import 'package:flutter/widgets.dart';

Widget hostPane(Widget page) => Padding(
  padding: const EdgeInsets.all(16), // the host's gutter
  child: AckTierWorkbenchLayout(
    maxWidth: double.infinity,
    padding: EdgeInsets.zero,
    child: page,
  ),
);
```

Give the pane bounded width and height, for example with `Expanded` in a
`Column`. `LocalNodeOverview`, `LocalNodePeersTab`, `LocalNodeDiagnosticsTab`
and `LocalNodeConfigTab` retain their page scroll views. `LocalNodeLogsTab`
fills the available height and scrolls its log list independently. No outer
scroll view is needed. The safe area and spacing inside cards are preserved.
`TrustedAclStudio` applies the same settings once around its header and all
five tabs. `StudioAclTab` also accepts the layout scope when mounted on its own.

### Switch between English and Chinese

The host owns the locale and any persistence. For an embedded panel inside a
Material app, rebuild `AckTierLocaleScope` with `Locale('en')` or `Locale('zh')`.
Omit `locale` to follow the host (other languages fall back to English).
`CockpitLanguageButton` reports the next locale; a host language picker can
update the same state. No theme callback or standalone preferences are needed.

```dart
// A field and a method on the host State.
Locale? _nodeLocale;

Widget nodePanel(Widget page) => AckTierLocaleScope(
  locale: _nodeLocale,
  child: Column(
    children: [
      CockpitLanguageButton(
        onLocaleChanged: (next) => setState(() => _nodeLocale = next),
      ),
      Expanded(child: page),
    ],
  ),
);
```

The scope affects its descendants. For dialogs and menus on the root navigator
to follow the same language, put the scope above that navigator (for example,
in `MaterialApp.builder`) or set these properties on the host `MaterialApp`:

```dart
MaterialApp(
  locale: _nodeLocale,
  supportedLocales: AckTierLocaleScope.supportedLocales,
  localizationsDelegates: AckTierLocaleScope.delegates,
  home: hostHome,
);
```

If your app already has its own locales or delegates, merge the lists instead
of replacing them. Keep the same widget key when switching languages so input
and pending requests survive the change.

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

### Embed the policy studio

```dart
Widget policyPane(TrustedNodeIdentity identity, TrustedNodeValidityDriver driver) =>
    AckTierWorkbenchLayout(
      maxWidth: double.infinity,
      padding: EdgeInsets.zero,
      child: TrustedAclStudio(
        identity: identity,
        driver: driver,
        showExitInfo: false,
      ),
    );
```

Keep the driver instance stable while working with the same signer. Its
`inspect()` can supply a non-empty **public** `TrustedSignerSnapshot.trustJson`
for both copy buttons and the one-paste enrollment invite. This also works with
a host driver; no mobile bridge is required. Omit the document to hide these
actions. The driver retains all private signing material.

`LocalNodeConsole` and `MobileNodePage` pass `showExitInfo` to their built-in
policy studio. When using `policyBuilder` or composing your own pages, set it
on `TrustedAclStudio` or `StudioAclTab` explicitly. Both default to `true`.
Hosts building their own header can import `PolicyTopKpisBar` from the same
`package:acktier_app/acktier.dart` entry point.

With `showExitInfo: false`, rule presets, the quick wizard, member editing and
connectivity tests omit internet exits and default routes. Ordinary members,
subnets, host aliases, isolation and mesh rules remain available. The simulator
uses the full policy and its original rule numbers. Saving a subnet preserves
existing default routes. Editing or deleting the visible part of a mixed rule
retains its hidden part with the original action and protocol. The source tab
shows a filtered, read-only preview; publishing uses the complete draft.

### Feed individual pages from an existing host

Omit `NodeCapability.exitNode` from the capabilities passed to `LocalNodeConsole`
and `LocalNodePeersTab`. When mounting `LocalNodeOverview` or
`LocalNodeConfigTab` directly, set `showExitControls: false`. The pages can
receive the original snapshot, including exit routes and warnings. Exit controls,
conflict dialogs and requests for the exit catalog/publication are disabled;
peer eligibility, Ping, peer transport and relay actions are independent.

To **hide all built-in exit information**, set `showExitInfo: false` on
`LocalNodeConsole` or on each individually mounted `LocalNodeOverview`,
`LocalNodePeersTab` and `LocalNodeConfigTab`. It takes precedence over
`showExitControls`, `NodeCapability.exitNode`, callbacks and exit backends.
The mobile equivalents are `MobileNodePage`, `MobileNodeOverview` and
`MobilePeersTab`. The default is `true`, preserving the standalone UI.

This removes exit roles, highlighting, warnings, actions, dialogs, catalog
and publication requests, and hides `0.0.0.0/0` and `::/0` from route labels.
Normal subnets, Ping, transport selection and per-hop relay controls stay
available according to their capabilities. The overview owns the built-in
topology detail actions. The original snapshot is never modified; custom
builders, `TopologyPreview.nodeActions` and host-supplied log messages remain
under host control.

```dart
LocalNodePeersTab(
  status: snapshot, mesh: mesh, client: backend, onRefresh: refreshHostSnapshot,
  showExitInfo: false,
  capabilities: const {
    NodeCapability.nodes, NodeCapability.ping,
    NodeCapability.peerTransport, NodeCapability.peerRelay,
  },
);
```

Keep one `NodeTelemetryBuffer` per backend. Feed it from the host's existing
snapshot and log handlers, then rebuild the pages (the buffer does not poll or
notify). Logs use daemon-shaped `time`, `level`, `source` and `message` fields.
Pause by setting `paused`; clear with `clearLogs()`. `recordSample` resets the
traffic baseline when authorization is lost. Call `reset()` when switching
backends, or to also discard logs and pause state at sign-out.

`LocalNodeOverview` shows recent events by default. If the host loads logs on
demand, pass `showRecentEvents: false, events: const []` to omit the entire
card, including **View all**. An enabled exit panel fills the row; otherwise
the topology follows the overview directly.

```dart
final telemetry = NodeTelemetryBuffer(); // keep in the host's State
telemetry.recordSample(snapshot);
telemetry.ingestDaemonLogs(logBatch);

LocalNodeOverview(
  status: snapshot, apiUrl: 'Host backend', busy: false,
  showExitInfo: false, onRefresh: refreshHostSnapshot,
  rxSeries: telemetry.rxSeries, txSeries: telemetry.txSeries,
  events: telemetry.recentOverviewEvents(),
);
LocalNodeLogsTab(
  entries: telemetry.logs, paused: telemetry.paused,
  onTogglePause: () => setState(() => telemetry.paused = !telemetry.paused),
  onClear: () => setState(telemetry.clearLogs),
);
```

### Embed enrollment

`LocalNodeJoinForm` hands a `LocalNodeJoinRequest` to the host, with `serverUrl`,
optional `hostname`, `authKey` and public `trustJson`. The host owns backend
selection, trust verification, enrollment and approval polling. Return
`LocalNodeJoinResult.pendingApproval` to display the approval state, or
`.joined` on success. Throw on failure to keep the fields available for retry;
the form displays a localized error without exposing exception details. The
optional `onCancel` callback leaves the form under host navigation. Use a new
widget key when changing the enrollment target or starting a new request.

```dart
// Read the locale inside the scope. A host that stops while awaiting approval
// can supply its own restart instructions.
Builder(
  builder: (context) => LocalNodeJoinForm(
    serverUrl: 'https://mesh.example.test',
    suggestHostname: false,
    helperText: Localizations.localeOf(context).languageCode == 'zh'
        ? '管理员批准后，请再次启动组网'
        : 'Start networking again after administrator approval.',
    onSubmit: submitUsingHostBackend,
    onCancel: closeHostJoinPage,
  ),
);

// Or render a compact field without reserving space for help.
LocalNodeEnrollmentCodeField(
  controller: hostCodeController,
  showHelperText: false,
);
```

Both widgets accept `helperText` and `showHelperText`. Omit them for the
built-in localized help that changes with the code and signing state.
Custom text is displayed verbatim, including while pending approval.
`showHelperText: false` takes precedence; blank text also hides the help.
These options do not change validation, paste, submission or node lifecycle.

Paste accepts an invitation, control URL, code or public trust JSON. It only
fills fields. Override interpretation via `onSmartPaste`, or use
`LocalNodeEnrollmentCodeField`, `DevicePublicKeyBanner`, and
`NodeOnboardingStepper` in your own layout. `parseSmartJoinInput` returns a
`ParsedJoinInput` (`JoinInputFields.isEmpty` detects unrecognized input).
Parsing does not verify trust or log submitted values.

## Example and packaging

The `example/` app uses its own navigation on desktop to mount Overview,
Nodes, Diagnostics, Logs and Join individually. It demonstrates language
switching, hidden exits and host-localized approval help. It also shows the mobile
workbench on mobile. It uses fake backends and does not open a VPN or service.
Run `flutter pub get` and `flutter test` from `example/` in either the checkout
or the extracted ZIP. The ZIP includes the public-interface regression tests.
To run it on a device, use `example/lib/main.dart` in a Flutter host with its
normal platform runners and the dependency above.

From the AckTier repository root, generate the versioned ZIP with Python 3.9
or newer:

```sh
python scripts/package_flutter_toolkit.py
```

The output goes to `dist/`. Use `--output` to choose another directory. The ZIP
is a Flutter source dependency for direct distribution.

The ZIP includes only the transitive Dart sources from `acktier.dart`, their
declared package dependencies (`flutter`, `material_ui` and `file_selector`),
and the example. It uses the Material icon font
(`uses-material-design: true`); the embedded pages do not need the standalone
desktop mark or flag-font assets. Use the host's platform runners and let
Flutter register the transitive plugins. Hosting the individual pages above
does not require `acktierd`, a CLI, a signing directory or a system service.
