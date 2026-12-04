import 'package:material_ui/material_ui.dart';

import '../services/center.dart' show Json;
import '../services/daemon_service.dart' show completeTrustedLocalSetup;
import '../services/desktop_settings.dart';
import '../services/local_node.dart';
import '../services/node_backend.dart';
import '../services/standalone_local_node.dart';
import '../services/transport_listeners.dart';
import 'desktop_tray.dart';
import 'local_node_console.dart';

class StandaloneLocalNodeConsole extends StatefulWidget {
  const StandaloneLocalNodeConsole({
    super.key,
    this.client,
    this.autoPoll = true,
    this.initialTrustedNode,
    this.initialTrustedPolicy,
    this.detectTrustedOnDisk = true,
    this.enableTray = false,
    this.settings,
    this.completeTrustedSetup = completeTrustedLocalSetup,
  });

  final LocalNodeClient? client;
  final bool autoPoll;
  final TrustedNodeIdentity? initialTrustedNode;
  final Json? initialTrustedPolicy;
  final bool detectTrustedOnDisk;
  final bool enableTray;
  final DesktopSettings? settings;
  final CompleteTrustedSetup completeTrustedSetup;

  @override
  State<StandaloneLocalNodeConsole> createState() =>
      _StandaloneLocalNodeConsoleState();
}

class _StandaloneLocalNodeConsoleState
    extends State<StandaloneLocalNodeConsole> {
  late final _runtime = StandaloneLocalNodeRuntime(
    client: widget.client,
    settings: widget.settings,
    completeTrustedSetup: widget.completeTrustedSetup,
  );
  late final _listeners = TransportListenerConfiguration(
    load: () => _runtime.client.loadTransportListeners(),
    save: (values) => _runtime.client.saveTransportListeners(values),
  );

  @override
  void dispose() {
    _runtime.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => LocalNodeConsole(
    client: _runtime.client,
    runtime: _runtime,
    transportListeners: _listeners,
    capabilities: desktopNodeCapabilities,
    autoPoll: widget.autoPoll,
    initialTrustedNode: widget.initialTrustedNode,
    initialTrustedPolicy: widget.initialTrustedPolicy,
    detectTrustedOnDisk: widget.detectTrustedOnDisk,
    showAppearance: true,
    frameBuilder: widget.enableTray
        ? (child, controls) => DesktopTray(
            canStartDaemon: controls.canStart,
            canStopDaemon: controls.canStop,
            canRestartDaemon: controls.canRestart,
            statusSummary: controls.summary,
            virtualIp: controls.virtualIp,
            onDaemonAction: controls.onAction,
            child: child,
          )
        : null,
  );
}
