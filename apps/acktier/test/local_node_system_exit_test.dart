import 'package:acktier_app/acktier.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

void main() {
  for (final cancelled in [false, true]) {
    testWidgets(
      'applying a global exit ${cancelled ? 'leaves it unchanged on cancellation' : 'waits for system routing'}',
      (tester) async {
        final runtime = _RoutingRuntime(cancelled: cancelled);
        await _applyExit(tester, runtime);

        expect(runtime.events, cancelled ? ['authorize'] : ['authorize', 'exit']);
        expect(runtime.client.exitSystemRoutes, !cancelled);
        if (cancelled) {
          expect(
            find.text('Administrator authorization was cancelled.'),
            findsWidgets,
          );
          expect(find.text('Exit node updated'), findsNothing);
        }
      },
    );
  }

  testWidgets('does not report an exit update without system routes', (
    tester,
  ) async {
    final runtime = _RoutingRuntime(cancelled: false);
    runtime.client
      ..systemTun = true
      ..canInstallRoutes = false;
    await _applyExit(tester, runtime);

    expect(runtime.events, ['exit']);
    expect(
      find.text('System traffic is not using the selected exit.'),
      findsWidgets,
    );
    expect(find.text('Exit node updated'), findsNothing);
  });

  testWidgets('does not confirm system routes belonging to another exit', (tester) async {
    final runtime = _RoutingRuntime(cancelled: false);
    runtime.client.appliedKey = 'nodekey:replacement';
    await _applyExit(tester, runtime);
    expect(runtime.client.exitSystemRoutes, isTrue);
    expect(find.text('System traffic is not using the selected exit.'), findsWidgets);
    expect(find.text('Exit node updated'), findsNothing);
  });

  testWidgets('retry confirms the same key after a rename', (tester) async {
    final runtime = _RoutingRuntime(cancelled: false);
    runtime.client.appliedExit = 'branch-node';
    await _applyExit(tester, runtime);
    expect(find.text('Exit node updated'), findsWidgets);
  });

  testWidgets('saving LAN settings succeeds across a rename with inactive routes', (tester) async {
    final runtime = _RoutingRuntime(cancelled: false);
    runtime.client
      ..canInstallRoutes = false
      ..appliedExit = 'branch-node';
    await _applyExit(tester, runtime, action: 'Allow local LAN');
    expect(runtime.events, ['exit']);
    expect(runtime.client.exitSystemRoutes, isFalse);
    expect(find.text('Exit node updated'), findsWidgets);
  });

  testWidgets('first local start installs the OS service for system TUN', (
    tester,
  ) async {
    final runtime = _RoutingRuntime(
      cancelled: false,
      offlineInitially: true,
      serviceInstalled: false,
    );
    await tester.binding.setSurfaceSize(const Size(1360, 980));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    await tester.pumpWidget(
      MaterialApp(
        home: LocalNodeConsole(
          client: runtime.client,
          runtime: runtime,
          autoPoll: true,
          capabilities: const {NodeCapability.exitNode},
        ),
      ),
    );
    await tester.pumpAndSettle();

    final start = find.text('Install service & start');
    await tester.ensureVisible(start);
    await tester.tap(start);
    await tester.pumpAndSettle();

    expect(runtime.events, ['authorize']);
    expect(runtime.client.online, isTrue);
    expect(runtime.client.systemTun, isTrue);
    expect(
      find.text('System service installed and started with system TUN.'),
      findsWidgets,
    );
  });

  testWidgets(
    'first local start refuses memory TUN on cancelled UAC and retries from dialog',
    (tester) async {
      final runtime = _RoutingRuntime(
        cancelled: true,
        offlineInitially: true,
        serviceInstalled: false,
      );
      await tester.binding.setSurfaceSize(const Size(1360, 980));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.pumpWidget(
        MaterialApp(
          home: LocalNodeConsole(
            client: runtime.client,
            runtime: runtime,
            autoPoll: true,
            capabilities: const {NodeCapability.exitNode},
          ),
        ),
      );
      await tester.pumpAndSettle();

      final start = find.text('Install service & start');
      await tester.ensureVisible(start);
      await tester.tap(start);
      await tester.pumpAndSettle();

      expect(runtime.events, ['authorize']);
      expect(runtime.client.online, isFalse);
      expect(find.text('System service authorization required'), findsOneWidget);

      runtime.cancelled = false;
      await tester.tap(find.text('Authorize & install service'));
      await tester.pumpAndSettle();

      expect(runtime.events, ['authorize', 'authorize']);
      expect(runtime.client.online, isTrue);
      expect(runtime.client.systemTun, isTrue);
    },
  );

  testWidgets(
    'online memory-TUN daemon shows one-click system service upgrade banner',
    (tester) async {
      final runtime = _RoutingRuntime(
        cancelled: false,
        offlineInitially: false,
        serviceInstalled: false,
      );
      await tester.binding.setSurfaceSize(const Size(1360, 980));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.pumpWidget(
        MaterialApp(
          home: LocalNodeConsole(
            client: runtime.client,
            runtime: runtime,
            autoPoll: false,
            capabilities: const {NodeCapability.exitNode},
          ),
        ),
      );
      await tester.pumpAndSettle();

      final installBtn = find.text('Install system service').first;
      await tester.ensureVisible(installBtn);
      await tester.tap(installBtn);
      await tester.pumpAndSettle();

      expect(runtime.events, ['authorize']);
      expect(runtime.client.systemTun, isTrue);
    },
  );

  testWidgets(
    'uninstalling system service stays offline now and requires UAC again on next launch',
    (tester) async {
      final runtime = _RoutingRuntime(
        cancelled: false,
        offlineInitially: false,
        serviceInstalled: true,
        enrolled: true,
      );
      runtime.client.systemTun = true;
      await tester.binding.setSurfaceSize(const Size(1360, 1500));
      addTearDown(() => tester.binding.setSurfaceSize(null));

      Widget buildApp(Key key) => MaterialApp(
        home: LocalNodeConsole(
          key: key,
          client: runtime.client,
          runtime: runtime,
          autoPoll: true,
          capabilities: const {NodeCapability.exitNode},
        ),
      );

      await tester.pumpWidget(buildApp(const ValueKey('first-session')));
      await tester.pumpAndSettle();

      await tester.tap(find.text('Config'));
      await tester.pumpAndSettle();
      final uninstall = find.text('Uninstall system service');
      await tester.ensureVisible(uninstall);
      await tester.tap(uninstall);
      await tester.pumpAndSettle();
      expect(
        find.text('Uninstall service while exit node is active?'),
        findsOneWidget,
      );
      await tester.tap(find.text('Uninstall anyway'));
      await tester.pumpAndSettle();

      expect(runtime.events, ['uninstall']);
      expect(runtime.serviceInstalled, isFalse);
      expect(runtime.client.online, isFalse);
      expect(runtime.nodeConfig.autoStartAfterApproval, isTrue);

      // Reopen desktop app: should automatically request UAC to reinstall OS service.
      await tester.pumpWidget(buildApp(const ValueKey('relaunch-session')));
      await tester.pumpAndSettle();

      expect(runtime.events, ['uninstall', 'authorize']);
      expect(runtime.serviceInstalled, isTrue);
      expect(runtime.client.online, isTrue);
      expect(runtime.client.systemTun, isTrue);
    },
  );

  testWidgets(
    'config hot-applies runtime changes without restart and warns before restart with active exit',
    (tester) async {
      final runtime = _RoutingRuntime(
        cancelled: false,
        offlineInitially: false,
        serviceInstalled: true,
        enrolled: true,
      );
      runtime.client.systemTun = true;
      await tester.binding.setSurfaceSize(const Size(1360, 1500));
      addTearDown(() => tester.binding.setSurfaceSize(null));

      await tester.pumpWidget(
        MaterialApp(
          home: LocalNodeConsole(
            client: runtime.client,
            runtime: runtime,
            autoPoll: false,
            capabilities: const {NodeCapability.exitNode},
          ),
        ),
      );
      await tester.pumpAndSettle();

      await tester.tap(find.text('Config'));
      await tester.pumpAndSettle();

      // Without startup-option changes (including UPnP hot-toggle), Save
      // hot-applies without restarting acktierd.
      await tester.tap(find.text('Enable UPnP / NAT-PMP mapping'));
      await tester.pumpAndSettle();
      final saveApply = find.text('Save & apply');
      expect(saveApply, findsOneWidget);
      await tester.ensureVisible(saveApply);
      await tester.tap(saveApply);
      await tester.pumpAndSettle();
      expect(runtime.events, ['runtime-config']);
      expect(find.text('Configuration applied (no restart).'), findsOneWidget);

      // Editing MTU (startup-only option) switches button to Save & restart and
      // prompts confirmation because exit node 'ccs' is active.
      final mtuField = find.descendant(
        of: find.widgetWithText(CockpitField, 'Tunnel MTU (1280 to 65535)'),
        matching: find.byType(TextField),
      );
      await tester.enterText(mtuField, '1400');
      await tester.pumpAndSettle();
      expect(find.text('Save & restart'), findsOneWidget);

      await tester.tap(find.text('Save & restart'));
      await tester.pumpAndSettle();
      expect(find.text('Restart while exit node is active?'), findsOneWidget);

      // Cancel prevents restart and traffic leak.
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();
      expect(runtime.events, ['runtime-config', 'runtime-config']);

      // Confirm restarts acktierd.
      await tester.tap(find.text('Save & restart'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Restart anyway'));
      await tester.pumpAndSettle();
      expect(runtime.events, [
        'runtime-config',
        'runtime-config',
        'runtime-config',
        'restart',
      ]);
    },
  );
}

Future<void> _applyExit(WidgetTester tester, _RoutingRuntime runtime, {String action = 'Apply'}) async {
  await tester.binding.setSurfaceSize(const Size(1360, 980));
  addTearDown(() => tester.binding.setSurfaceSize(null));
  await tester.pumpWidget(
    MaterialApp(
      home: LocalNodeConsole(
        client: runtime.client,
        runtime: runtime,
        autoPoll: false,
        capabilities: const {NodeCapability.exitNode},
      ),
    ),
  );
  await tester.pumpAndSettle();
  final apply = find.text(action);
  await tester.ensureVisible(apply);
  await tester.tap(apply);
  await tester.pumpAndSettle();
}

class _RoutingBackend extends LocalNodeBackend {
  _RoutingBackend(this.events, {this.online = true});

  final List<String> events;
  bool online;
  bool systemTun = false;
  bool exitSystemRoutes = false;
  bool canInstallRoutes = true;
  String appliedExit = 'ccs';
  String appliedKey = 'nodekey:original';

  @override
  Future<Json> status() async {
    if (!online) throw const AppFailure('daemon_unreachable');
    return {
      'state': 'Running',
      'networkAuthorized': true,
      'systemTUN': systemTun,
      'exitSystemRoutes': exitSystemRoutes,
      'exitNode': events.contains('exit') ? appliedExit : 'ccs',
      'exitNodePublicKey': events.contains('exit') ? appliedKey : 'nodekey:original',
      'ipv4': '10.77.77.8',
      'peers': [
        {
          'name': 'ccs',
          'ipv4': '10.77.77.5',
          'online': true,
          'approvedRoutes': ['0.0.0.0/0'],
        },
      ],
    };
  }

  @override
  Future<void> updateRuntimeConfig(Json body) async {
    events.add('runtime-config');
  }

  @override
  Future<void> setExitNode(
    String? exitNode, {
    bool? allowLanAccess,
    bool? blockL2Outbound,
    bool? blockDirectBypass,
    bool? exitNoFallback,
    List<String>? exitBypass,
    List<String>? exitBypassDomains,
    List<String>? exitBypassDns,
  }) async {
    expect(exitNode, isNull);
    events.add('exit');
    exitSystemRoutes = systemTun && canInstallRoutes;
  }
}

class _RoutingRuntime
    implements
        LocalNodeRuntime,
        DesktopConfigRuntime,
        DesktopSystemRoutingRuntime {
  _RoutingRuntime({
    required this.cancelled,
    this.offlineInitially = false,
    this.serviceInstalled,
    this.enrolled = false,
  });

  bool cancelled;
  final bool offlineInitially;
  final bool enrolled;
  bool? serviceInstalled;
  DesktopNodeConfig _nodeConfig = const DesktopNodeConfig();
  final events = <String>[];

  @override
  DesktopNodeConfig get nodeConfig => _nodeConfig;

  @override
  void saveNodeConfig(DesktopNodeConfig config) {
    _nodeConfig = config;
  }

  @override
  Future<void> deleteEnrollment({TrustedNodeIdentity? trusted}) async {}

  @override
  late final _RoutingBackend client = _RoutingBackend(
    events,
    online: !offlineInitially,
  );

  @override
  bool get targetsLocalDaemon => true;

  @override
  String get activeEndpoint => 'unix:///run/acktier/acktierd.sock';

  @override
  bool get isKernelIpc => true;

  @override
  String get endpointSetting => 'auto';

  @override
  String get executable => 'acktierd';

  @override
  bool matchesService(DaemonServiceStatus? status) => false;

  @override
  Future<LocalNodeRuntimeStatus> inspect() async => (
    service: serviceInstalled == null
        ? null
        : DaemonServiceStatus(
            backend: 'systemd',
            serviceName: 'acktierd',
            installed: serviceInstalled!,
            running: serviceInstalled! && client.online,
            state: serviceInstalled! && client.online ? 'Running' : 'Stopped',
            ipcAddr: activeEndpoint,
            statePath: '/var/lib/acktier/state.json',
            logPath: '/var/log/acktierd.log',
          ),
    enrollment: offlineInitially || enrolled
        ? (
            ready: true,
            pending: false,
            serverUrl: 'https://mesh.example.com:8443',
            nodeKey: 'nodekey:self',
            hostname: 'desktop-node',
          )
        : null,
  );

  @override
  Future<void> controlService(String action) async {
    events.add(action);
    if (action == 'uninstall') {
      serviceInstalled = false;
      client
        ..online = false
        ..systemTun = false;
    }
  }

  @override
  Future<void> change(DaemonAction action, {bool applySettings = false}) async {
    if (action == DaemonAction.start) {
      events.add('start-user');
      client.online = true;
    } else if (action == DaemonAction.restart) {
      events.add('restart');
      client.online = true;
    }
  }

  @override
  Future<void> enableSystemRouting() async {
    events.add('authorize');
    if (cancelled) throw const AppFailure('service_authorization_cancelled');
    serviceInstalled = true;
    client
      ..online = true
      ..systemTun = true;
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}
