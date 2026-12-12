import 'package:acktier_app/acktier.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

class _HostDesktopNode extends LocalNodeBackend {
  int statusCalls = 0;
  int exitReads = 0;

  @override
  Future<Json> internetExits(
    String target, {
    String? id,
    String? expected,
  }) async {
    exitReads++;
    return {'enabled': false, 'choices': <Json>[]};
  }

  @override
  Future<Json> status() async {
    statusCalls++;
    return {
      'state': 'Running',
      'networkAuthorized': true,
      'selfName': 'embedded-desktop',
      'ipv4': '10.77.1.1',
      'exitNode': 'edge',
      'exitNodePublicKey': 'edge-key',
      'exitConflictPending': 'edge',
      'exitConflictCleared': 'edge',
      'exitSystemRoutes': false,
      'exitNodeWarning': 'Host-only exit warning',
      'selfIsExitNode': true,
      'exitUpstream': {'enabled': true},
      'peers': [
        {
          'name': 'edge',
          'ipv4': '10.77.1.2',
          'nodeKey': 'edge-key',
          'online': true,
          'approvedRoutes': ['0.0.0.0/0'],
        },
      ],
    };
  }
}

class _HostMobileNode implements MobileNodeBackend {
  final commands = <String>[];
  bool connected = false;

  Json get status => {
    'ready': true,
    'running': connected,
    'connected': connected,
    'authorized': connected,
  };

  @override
  Future<Json?> invokeStatus(String command, [Object? arguments]) async {
    commands.add(command);
    return status;
  }

  @override
  Future<MobileNodeReply> rpc(String action, [Json payload = const {}]) async {
    throw StateError('Unexpected RPC $action');
  }
}

class _HostVpn implements MobileVpnControl {
  _HostVpn(this.backend);

  final _HostMobileNode backend;
  int connections = 0;

  @override
  Future<Json?> connect() async {
    connections++;
    backend.connected = true;
    return backend.status;
  }

  @override
  Future<Json?> disconnect() async {
    backend.connected = false;
    return backend.status;
  }
}

void main() {
  testWidgets('embedded desktop works without standalone process management', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1280, 900));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final backend = _HostDesktopNode();
    await tester.pumpWidget(
      MaterialApp(
        home: LocalNodeConsole(
          client: backend,
          autoPoll: false,
          policyBuilder: (_, _) => const Text('Host policy'),
          configBuilder: (_, _) => const Text('Host configuration'),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(backend.statusCalls, 1);
    expect(find.text('Start local daemon'), findsNothing);
    expect(find.text('Global exit node'), findsNothing);
    expect(find.text('Diagnostics'), findsNothing);
    expect(find.text('Logs'), findsNothing);
    await tester.tap(find.text('Config'));
    await tester.pumpAndSettle();
    expect(find.text('Host configuration'), findsOneWidget);
  });

  testWidgets('mobile uses only the injected VPN and hides unsupported tabs', (
    tester,
  ) async {
    final node = _HostMobileNode();
    final vpn = _HostVpn(node);
    await tester.pumpWidget(
      MaterialApp(
        home: MobileNodePage(backend: node, vpn: vpn, capabilities: const {}),
      ),
    );
    await tester.pumpAndSettle();

    expect(vpn.connections, 0);
    expect(find.byType(NavigationBar), findsNothing);
    expect(find.text('Join network'), findsNothing);
    expect(find.text('Center administration'), findsNothing);
    await tester.tap(find.widgetWithText(FilledButton, 'Connect VPN'));
    await tester.pumpAndSettle();

    expect(vpn.connections, 1);
    expect(node.commands, everyElement('status'));
    expect(find.text('Disconnect'), findsOneWidget);

    await tester.pumpWidget(
      MaterialApp(
        home: MobileNodePage(
          backend: node,
          vpn: vpn,
          capabilities: const {NodeCapability.ping},
          logsBuilder: (_, _) => const Text('Host logs'),
        ),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Diagnostics'));
    await tester.pumpAndSettle();
    expect(find.text('Peer ping'), findsOneWidget);
    expect(find.text('Run NetCheck'), findsNothing);
    expect(find.text('Roam refresh'), findsNothing);
    await tester.tap(find.text('Logs'));
    await tester.pumpAndSettle();
    expect(find.text('Host logs'), findsOneWidget);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  test('public library exports desktop node config types', () {
    const config = DesktopNodeConfig(mtu: 1400, relayMode: 'on');
    expect(DesktopNodeConfig.fromJson(config.toJson()).mtu, 1400);
    expect(config.toDaemonOptions()['relay-mode'], 'on');
    expect(DesktopConfigRuntime, isNotNull);
  });

  for (final (locale, width) in [('en', 1280.0), ('zh', 440.0)]) {
    testWidgets('individual pages gate local exits ($locale)', (tester) async {
      await tester.binding.setSurfaceSize(Size(width, 880));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final backend = _HostDesktopNode();
      final status = await backend.status();
      Widget host(Widget page) => MaterialApp(
        locale: Locale(locale),
        supportedLocales: const [Locale('en'), Locale('zh')],
        localizationsDelegates: GlobalMaterialLocalizations.delegates,
        home: Scaffold(body: page),
      );
      Widget overview({bool allowed = true}) => host(
        LocalNodeOverview(
          status: status,
          rxSeries: const [],
          txSeries: const [],
          events: const [],
          busy: false,
          apiUrl: 'host',
          onRefresh: () {},
          showExitControls: allowed,
          exitBackend: backend,
        ),
      );

      await tester.pumpWidget(overview(allowed: false));
      await tester.pumpAndSettle();
      expect(find.byType(AlertDialog), findsNothing);
      expect(find.text('Host-only exit warning'), findsNothing);
      expect(backend.exitReads, 0);

      await tester.pumpWidget(
        host(
          LocalNodePeersTab(
            status: status,
            mesh: null,
            client: backend,
            onRefresh: () {},
            capabilities: const {NodeCapability.nodes, NodeCapability.ping},
            onSetExitNode: (_) async => fail('Disabled exit callback invoked'),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.text('Host-only exit warning'), findsNothing);
      expect(find.byType(AlertDialog), findsNothing);
      expect(find.text('edge'), findsWidgets);
      expect(find.text('Ping'), findsWidgets);
      expect(find.text(locale == 'zh' ? '可做出口' : 'Exit capable'), findsWidgets);
      expect(
        find.text(locale == 'zh' ? '已选出口' : 'Selected exit'),
        findsNothing,
      );
      expect(find.text(locale == 'zh' ? '重试出口' : 'Retry exit'), findsNothing);

      // Standalone defaults still surface the conflict, with the same snapshot.
      await tester.pumpWidget(overview());
      await tester.pumpAndSettle();
      expect(find.byType(AlertDialog), findsOneWidget);
      expect(tester.takeException(), isNull);
    });
  }
}
