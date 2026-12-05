import 'package:acktier_app/acktier.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

class _HostDesktopNode extends LocalNodeBackend {
  int statusCalls = 0;

  @override
  Future<Json> status() async {
    statusCalls++;
    return {
      'state': 'Running',
      'networkAuthorized': true,
      'selfName': 'embedded-desktop',
      'ipv4': '10.77.1.1',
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
}
