# AckTier app

An early native Flutter management client for Windows, macOS, Linux, Android, and iOS. Desktop styling follows the AckTier OpenWrt frontend; all five platforms share the management screens and forms. Navigation uses a top bar on wide windows and a bottom bar on narrow ones.

## Connect

- **Center administration:** Enter the center's Web admin URL (`-admin-listen`) and administrator password. Use HTTPS outside loopback. The app uses the existing session and CSRF APIs; credentials are not persisted. Center-managed mode supports setup, overview, device approval and removal through drafts, enrollment codes, policy drafting and publication, and audit. In trusted-node mode the center shows the read-only overview and audit.
- **Trusted node (desktop):** Open **Config → Pair this node** on the signing device. AckTier carries over the node control URL (`-listen`) from configuration or center setup and defaults to the bundled `acktierd` and the per-user signing directory. Enter the one-time pairing code. The app authorizes this device's separate network identity, verifies enrollment, and starts the core. Use **Policy and ACL** in the main window to manage devices, issue enrollment codes, and publish policy. If an older desktop version only paired the signer, **Finish local setup** completes enrollment with the same signer and center. AckTier remembers the signing center and language. Use **Advanced options** to override the executable or signing directory.
- **Local daemon (desktop):** Choose **Join network** first. In center-managed mode, enter the center's node control URL and a newly issued enrollment code. The code carries the public trust, so no separate file is needed. On first enrollment in trusted-node mode or with an older code, drop the administrator's `trust.json` into the trust-file area or select it with **Choose trust.json**. The app validates and saves a local copy for reuse. Complete approval and retry if needed. Once enrollment is confirmed, start `acktierd` from the overview or tray. Mesh data appears only with active authorization; exiting the tray app leaves the daemon running.

- **Android and iOS nodes:** Open the node page, enter the center's node control URL and enrollment code, and choose `trust.json` if the trusted signer or an older code requires it. Retry after approval, then select **Connect VPN** and allow the phone to add the VPN. AckTier routes peer addresses and explicitly approved subnets without installing a default exit route or changing system DNS. The center administration entry remains available. Phones participate as ordinary nodes; pairing a signing node is a desktop workflow.

The macOS runner targets direct distribution so it can invoke the installed Go CLI and use a signing directory outside the app container.

Launching the desktop app again restores the existing window, including when it is hidden in the tray.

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
