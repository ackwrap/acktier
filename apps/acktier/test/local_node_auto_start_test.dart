import 'dart:async';

import 'package:acktier_app/acktier.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

void main() {
  testWidgets('approval auto-start survives until the node is authorized', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1280, 900));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final runtime = _ApprovedEnrollmentRuntime();
    addTearDown(runtime.client.snapshots.close);
    Widget console() => MaterialApp(
      home: LocalNodeConsole(client: runtime.client, runtime: runtime),
    );

    try {
      await tester.pumpWidget(console());
      await tester.pumpAndSettle();
      expect(runtime.starts, 1);
      expect(runtime.nodeConfig.autoStartAfterApproval, isTrue);

      // The process became reachable, then exited before joining the network.
      await tester.pumpWidget(const SizedBox.shrink());
      runtime.client.currentStatus = null;
      await tester.pumpWidget(console());
      await tester.pumpAndSettle();
      expect(runtime.starts, 2);
      expect(runtime.nodeConfig.autoStartAfterApproval, isTrue);

      runtime.client.currentStatus = const {
        'state': 'Running',
        'networkAuthorized': true,
      };
      runtime.client.snapshots.add({
        'type': 'snapshot',
        'status': runtime.client.currentStatus,
      });
      await tester.pumpAndSettle();
      expect(runtime.nodeConfig.autoStartAfterApproval, isFalse);
    } finally {
      await tester.pumpWidget(const SizedBox.shrink());
    }
  });
}

class _ApprovalBackend extends LocalNodeBackend {
  final snapshots = StreamController<Json>.broadcast();
  Json? currentStatus;

  @override
  Future<Json> status() async =>
      currentStatus ?? (throw const AppFailure('daemon_unreachable'));

  @override
  Stream<Json> watch() => snapshots.stream;
}

class _ApprovedEnrollmentRuntime
    implements LocalNodeRuntime, DesktopConfigRuntime {
  @override
  final _ApprovalBackend client = _ApprovalBackend();
  @override
  DesktopNodeConfig nodeConfig = const DesktopNodeConfig(
    autoStartAfterApproval: true,
  );

  int starts = 0;

  @override
  String get executable => 'acktierd';
  @override
  String get endpointSetting => activeEndpoint;
  @override
  String get activeEndpoint => 'http://127.0.0.1:41920';
  @override
  bool get isKernelIpc => false;
  @override
  bool get targetsLocalDaemon => true;

  @override
  Future<LocalNodeRuntimeStatus> inspect() async => (
    service: null,
    enrollment: (
      ready: true,
      pending: false,
      serverUrl: 'https://center.test',
      nodeKey: 'nodekey:fixture',
      hostname: 'fixture',
    ),
  );

  @override
  bool matchesService(DaemonServiceStatus? status) => false;

  @override
  Future<void> change(DaemonAction action, {bool applySettings = false}) async {
    expect(action, DaemonAction.start);
    starts++;
    client.currentStatus = const {
      'state': 'Stopped',
      'networkAuthorized': false,
      'wantRunning': true,
    };
  }

  @override
  void saveNodeConfig(DesktopNodeConfig config) => nodeConfig = config;

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}
