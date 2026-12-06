import 'dart:convert';
import 'dart:io';

import 'package:acktier_app/acktier.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

class _FakeP2pBackend extends LocalNodeBackend {
  _FakeP2pBackend({Json? initialP2p})
    : p2pState = initialP2p ??
          {
            'enabled': false,
            'isAdmin': false,
            'networkId': '',
            'policyVersion': 0,
            'pendingApproval': false,
            'pendingJoins': <Json>[],
            'relays': <String>[],
          };

  Json p2pState;
  final calls = <({String method, Object? body})>[];

  @override
  Future<Json> status() async => {
    'state': 'Running',
    'networkAuthorized': p2pState['enabled'] == true &&
        p2pState['pendingApproval'] != true,
    'networkMode': p2pState['enabled'] == true ? 'decentralized' : 'center',
    'decentralized': p2pState,
    'selfName': 'test-node',
    'peers': const <Json>[],
  };

  @override
  Future<Json> p2pStatus() async {
    calls.add((method: 'p2pStatus', body: null));
    return Json.from(p2pState);
  }

  @override
  Future<Json> p2pInit(Json body) async {
    calls.add((method: 'p2pInit', body: body));
    p2pState = {
      'enabled': true,
      'isAdmin': true,
      'networkId': 'net_created_42',
      'policyVersion': 1,
      'pendingApproval': false,
      'pendingJoins': [
        {
          'nodeKey': 'nodekey:pending-laptop-123',
          'hostname': 'laptop-pending',
          'requestedAt': '2026-12-06T12:00:00Z',
        },
      ],
      'relays': body['relays'] ?? const <String>[],
    };
    return Json.from(p2pState);
  }

  @override
  Future<Json> p2pInvite(Json body) async {
    calls.add((method: 'p2pInvite', body: body));
    return {
      'uri': 'acktier-p2p://v1/net_created_42?code=abc123',
      'joinCode': 'abc123',
      'networkId': 'net_created_42',
      'expiresAt': '2026-12-06T12:15:00Z',
      'autoApprove': body['autoApprove'] == true,
    };
  }

  @override
  Future<Json> p2pJoin(Json body) async {
    calls.add((method: 'p2pJoin', body: body));
    p2pState = {
      'enabled': true,
      'isAdmin': false,
      'networkId': 'net_remote_99',
      'policyVersion': 2,
      'pendingApproval': true,
      'pendingJoins': <Json>[],
      'relays': <String>[],
    };
    return Json.from(p2pState);
  }

  @override
  Future<Json> p2pApprove(String nodeKey) async {
    calls.add((method: 'p2pApprove', body: nodeKey));
    final remaining = (p2pState['pendingJoins'] as List? ?? const [])
        .whereType<Json>()
        .where((e) => e['nodeKey'] != nodeKey)
        .toList();
    p2pState = {
      ...p2pState,
      'policyVersion': ((p2pState['policyVersion'] as num?)?.toInt() ?? 1) + 1,
      'pendingJoins': remaining,
    };
    return Json.from(p2pState);
  }

  @override
  Future<Json> p2pRevoke(String nodeKey) async {
    calls.add((method: 'p2pRevoke', body: nodeKey));
    return Json.from(p2pState);
  }

  @override
  Future<Json> p2pRecoveryExport(String passphrase) async {
    calls.add((method: 'p2pRecoveryExport', body: passphrase));
    return {
      'recovery': {
        'version': 1,
        'networkId': p2pState['networkId'],
        'ciphertext': 'enc-payload',
      },
    };
  }

  @override
  Future<Json> p2pRecoveryImport(Json body) async {
    calls.add((method: 'p2pRecoveryImport', body: body));
    p2pState = {
      'enabled': true,
      'isAdmin': true,
      'networkId': 'net_restored_77',
      'policyVersion': 5,
      'pendingApproval': false,
      'pendingJoins': <Json>[],
      'relays': body['relays'] ?? const <String>[],
    };
    return Json.from(p2pState);
  }
}

Widget _wrapApp(Widget child, {Locale? locale}) => MaterialApp(
  theme: ackTierTheme(Brightness.light),
  locale: locale,
  localizationsDelegates: GlobalMaterialLocalizations.delegates,
  supportedLocales: const [Locale('en'), Locale('zh')],
  home: Scaffold(body: SingleChildScrollView(child: child)),
);

void main() {
  test('LocalNodeClient calls all 8 P2P LocalAPI endpoints with auth', () async {
    final prevOverrides = HttpOverrides.current;
    HttpOverrides.global = null;
    addTearDown(() => HttpOverrides.global = prevOverrides);

    final received = <({String method, String path, String? auth, Json? body})>[];
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(() => server.close(force: true));

    server.listen((req) async {
      final raw = await utf8.decoder.bind(req).join();
      final decoded = raw.isEmpty ? null : jsonDecode(raw) as Json;
      received.add((
        method: req.method,
        path: req.uri.path,
        auth: req.headers.value(HttpHeaders.authorizationHeader),
        body: decoded,
      ));
      req.response.headers.contentType = ContentType.json;
      final responseBody = switch (req.uri.path) {
        '/local/v1/p2p/invite' => {
          'uri': 'acktier-p2p://v1/net_1?code=xyz',
          'joinCode': 'xyz',
          'networkId': 'net_1',
          'expiresAt': '2026-12-06T12:15:00Z',
          'autoApprove': true,
        },
        '/local/v1/p2p/recovery/export' => {
          'recovery': {'version': 1, 'ciphertext': 'cipher'},
        },
        _ => {
          'enabled': true,
          'isAdmin': true,
          'networkId': 'net_1',
          'policyVersion': 2,
          'pendingApproval': false,
          'pendingJoins': <Json>[],
          'relays': <String>[],
        },
      };
      req.response.write(jsonEncode(responseBody));
      await req.response.close();
    });

    final client = LocalNodeClient(
      baseUrl: 'http://127.0.0.1:${server.port}',
      token: 'secret-token',
    );
    addTearDown(client.close);

    expect((await client.p2pStatus())['networkId'], 'net_1');
    await client.p2pInit({
      'hostname': 'my-pc',
      'autoIpv6': true,
      'relays': ['wss://r.example'],
    });
    expect(
      (await client.p2pInvite({'ttlSeconds': 900, 'autoApprove': true}))['uri'],
      'acktier-p2p://v1/net_1?code=xyz',
    );
    await client.p2pJoin({
      'invite': 'acktier-p2p://v1/net_1?code=xyz',
      'hostname': 'laptop',
    });
    await client.p2pApprove('nodekey:abc');
    await client.p2pRevoke('nodekey:def');
    expect(
      ((await client.p2pRecoveryExport('pass123'))['recovery'] as Json)['version'],
      1,
    );
    await client.p2pRecoveryImport({
      'recovery': {'version': 1},
      'passphrase': 'pass123',
      'hostname': 'restored',
      'autoIpv6': false,
      'relays': <String>[],
      'minVersion': 0,
    });

    expect(received.map((r) => '${r.method} ${r.path}'), [
      'GET /local/v1/p2p/status',
      'POST /local/v1/p2p/init',
      'POST /local/v1/p2p/invite',
      'POST /local/v1/p2p/join',
      'POST /local/v1/p2p/approve',
      'POST /local/v1/p2p/revoke',
      'POST /local/v1/p2p/recovery/export',
      'POST /local/v1/p2p/recovery/import',
    ]);
    expect(received.every((r) => r.auth == 'Bearer secret-token'), isTrue);
    expect(received[4].body, {'nodeKey': 'nodekey:abc'});
    expect(received[5].body, {'nodeKey': 'nodekey:def'});
  });

  testWidgets(
    'DecentralizedMeshCard supports Create, Invite, Approve, and Recovery Export',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1100, 900));
      addTearDown(() => tester.binding.setSurfaceSize(null));

      String? clipboardText;
      final messenger = tester.binding.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
        if (call.method == 'Clipboard.setData') {
          clipboardText = (call.arguments as Map)['text'] as String?;
        }
        return null;
      });
      addTearDown(
        () => messenger.setMockMethodCallHandler(SystemChannels.platform, null),
      );

      final backend = _FakeP2pBackend();
      var refreshCount = 0;

      await tester.pumpWidget(
        _wrapApp(
          DecentralizedMeshCard(
            backend: backend,
            initialHostname: 'my-pc',
            onStatusChanged: () => refreshCount++,
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Accessible even when not enrolled to any center.
      expect(find.text('Decentralized Mesh (Zero-Center)'), findsOneWidget);
      expect(find.text('Not configured'), findsOneWidget);
      expect(find.text('Create network'), findsOneWidget);
      expect(find.text('Join via invite'), findsOneWidget);

      // Create network flow
      await tester.tap(find.text('Create network'));
      await tester.pumpAndSettle();
      expect(find.text('Create decentralized network'), findsOneWidget);
      await tester.tap(find.text('Auto-enable IPv6 overlay'));
      await tester.pump();
      await tester.enterText(
        find.descendant(
          of: find.widgetWithText(
            CockpitField,
            'Custom relay URLs (optional, one per line or comma-separated)',
          ),
          matching: find.byType(TextField),
        ),
        'wss://relay.example.com',
      );
      await tester.tap(find.text('Create'));
      await tester.pumpAndSettle();

      expect(backend.calls.last.method, 'p2pInit');
      expect(backend.calls.last.body, {
        'hostname': 'my-pc',
        'autoIpv6': true,
        'relays': ['wss://relay.example.com'],
      });
      expect(refreshCount, 1);
      expect(find.text('net_created_42'), findsOneWidget);
      expect(find.text('v1'), findsOneWidget);
      expect(find.text('laptop-pending'), findsOneWidget);

      // Generate invite flow with auto-approve and one-click copy
      await tester.tap(find.text('Generate invite'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Auto-approve joining devices'));
      await tester.pump();
      await tester.tap(find.text('Generate'));
      await tester.pumpAndSettle();

      expect(backend.calls.last.method, 'p2pInvite');
      expect(backend.calls.last.body, {'ttlSeconds': 900, 'autoApprove': true});
      expect(
        find.text('acktier-p2p://v1/net_created_42?code=abc123'),
        findsOneWidget,
      );
      await tester.tap(find.text('Copy invite URI'));
      await tester.pumpAndSettle();
      expect(clipboardText, 'acktier-p2p://v1/net_created_42?code=abc123');
      await tester.tap(find.text('Close'));
      await tester.pumpAndSettle();

      // Approve pending join request
      await tester.tap(find.text('Approve'));
      await tester.pumpAndSettle();
      expect(backend.calls.last.method, 'p2pApprove');
      expect(backend.calls.last.body, 'nodekey:pending-laptop-123');
      expect(find.text('v2'), findsOneWidget);
      expect(find.text('No pending join requests'), findsOneWidget);

      // Export encrypted recovery backup
      await tester.tap(find.text('Export recovery'));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.descendant(
          of: find.widgetWithText(CockpitField, 'Recovery passphrase'),
          matching: find.byType(TextField),
        ),
        'strong-pass',
      );
      await tester.enterText(
        find.descendant(
          of: find.widgetWithText(CockpitField, 'Confirm passphrase'),
          matching: find.byType(TextField),
        ),
        'strong-pass',
      );
      await tester.tap(find.text('Export encrypted JSON'));
      await tester.pumpAndSettle();
      expect(backend.calls.last.method, 'p2pRecoveryExport');
      expect(backend.calls.last.body, 'strong-pass');
      expect(find.textContaining('"ciphertext": "enc-payload"'), findsOneWidget);
      await tester.tap(find.text('Close'));
      await tester.pumpAndSettle();
    },
  );

  testWidgets('DecentralizedMeshCard supports Join via invite and Recovery Import', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1100, 900));
    addTearDown(() => tester.binding.setSurfaceSize(null));

    final backend = _FakeP2pBackend();

    await tester.pumpWidget(
      _wrapApp(
        DecentralizedMeshCard(backend: backend, initialHostname: 'laptop'),
      ),
    );
    await tester.pumpAndSettle();

    // Join flow
    await tester.tap(find.text('Join via invite'));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.descendant(
        of: find.widgetWithText(CockpitField, 'Invite URI'),
        matching: find.byType(TextField),
      ),
      'acktier-p2p://v1/net_remote_99?code=joinme',
    );
    await tester.tap(find.text('Join'));
    await tester.pumpAndSettle();

    expect(backend.calls.last.method, 'p2pJoin');
    expect(backend.calls.last.body, {
      'invite': 'acktier-p2p://v1/net_remote_99?code=joinme',
      'hostname': 'laptop',
    });
    expect(find.text('Pending approval'), findsOneWidget);
    expect(find.text('net_remote_99'), findsOneWidget);

    // Recovery Import flow
    await tester.tap(find.text('Restore from recovery'));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.descendant(
        of: find.widgetWithText(CockpitField, 'Encrypted recovery JSON'),
        matching: find.byType(TextField),
      ),
      '{"version":1,"ciphertext":"abc"}',
    );
    await tester.enterText(
      find.descendant(
        of: find.widgetWithText(CockpitField, 'Recovery passphrase'),
        matching: find.byType(TextField),
      ),
      'strong-pass',
    );
    await tester.tap(find.text('Restore'));
    await tester.pumpAndSettle();

    expect(backend.calls.last.method, 'p2pRecoveryImport');
    expect(backend.calls.last.body, {
      'recovery': {'version': 1, 'ciphertext': 'abc'},
      'passphrase': 'strong-pass',
      'hostname': 'laptop',
      'autoIpv6': false,
      'relays': <String>[],
      'minVersion': 0,
    });
    expect(find.text('net_restored_77'), findsOneWidget);
    expect(find.text('v5'), findsOneWidget);
  });

  testWidgets(
    'LocalNodePeersTab renders dual_ipv4_symmetric_nat and udp_blocked diagnostics in EN and ZH',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1280, 900));
      addTearDown(() => tester.binding.setSurfaceSize(null));

      final backend = _FakeP2pBackend();
      final status = {
        'state': 'Running',
        'networkAuthorized': true,
        'networkMode': 'decentralized',
        'selfName': 'my-pc',
        'ipv4': '10.77.0.1',
        'peers': [
          {
            'nodeKey': 'peer-sym',
            'name': 'sym-peer',
            'hostname': 'sym-peer',
            'os': 'linux',
            'ipv4': '10.77.0.2',
            'online': true,
            'activePath': 'relay',
            'rttMillis': 45.0,
            'directBlockReason': 'dual_ipv4_symmetric_nat',
          },
          {
            'nodeKey': 'peer-udp',
            'name': 'udp-peer',
            'hostname': 'udp-peer',
            'os': 'windows',
            'ipv4': '10.77.0.3',
            'online': true,
            'activePath': 'direct-tcp',
            'rttMillis': 30.0,
            'directBlockReason': 'udp_blocked',
          },
        ],
      };

      await tester.pumpWidget(
        MaterialApp(
          theme: ackTierTheme(Brightness.light),
          locale: const Locale('en'),
          localizationsDelegates: GlobalMaterialLocalizations.delegates,
          supportedLocales: const [Locale('en'), Locale('zh')],
          home: Scaffold(
            body: LocalNodePeersTab(
              status: status,
              mesh: const {},
              client: backend,
              onRefresh: () {},
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('Symmetric NAT blocked'), findsOneWidget);
      expect(
        find.textContaining('Both peers are behind IPv4-only Symmetric NAT'),
        findsOneWidget,
      );
      expect(find.text('UDP blocked'), findsOneWidget);

      // Verify Chinese localization comes from l10n_zh_p2p.dart
      await tester.pumpWidget(
        MaterialApp(
          theme: ackTierTheme(Brightness.light),
          locale: const Locale('zh'),
          localizationsDelegates: GlobalMaterialLocalizations.delegates,
          supportedLocales: const [Locale('en'), Locale('zh')],
          home: Scaffold(
            body: LocalNodePeersTab(
              status: status,
              mesh: const {},
              client: backend,
              onRefresh: () {},
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('双对称 NAT 阻断直连'), findsOneWidget);
      expect(find.textContaining('纯 IPv4 对称型 NAT'), findsOneWidget);
      expect(find.text('UDP 路径受阻'), findsOneWidget);
    },
  );

  testWidgets('NetworkModeBadge displays Decentralized mode in desktop and mobile overview', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1280, 900));
    addTearDown(() => tester.binding.setSurfaceSize(null));

    final decentralizedStatus = {
      'state': 'Running',
      'networkAuthorized': true,
      'networkMode': 'decentralized',
      'selfName': 'mesh-admin',
      'ipv4': '10.77.0.1',
      'decentralized': {
        'enabled': true,
        'isAdmin': true,
        'networkId': 'net_alpha',
        'policyVersion': 4,
        'pendingApproval': false,
        'pendingJoins': [
          {
            'nodeKey': 'nk-1',
            'hostname': 'guest-node',
            'requestedAt': '2026-12-06T10:00:00Z',
          },
        ],
        'relays': <String>[],
      },
      'peers': <Json>[],
    };

    await tester.pumpWidget(
      MaterialApp(
        theme: ackTierTheme(Brightness.light),
        home: Scaffold(
          body: LocalNodeOverview(
            status: decentralizedStatus,
            rxSeries: const [],
            txSeries: const [],
            events: const [],
            busy: false,
            apiUrl: 'pipe://acktier',
            onRefresh: () {},
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('Zero-Center P2P'), findsOneWidget);
    expect(find.text('Admin · v4'), findsOneWidget);
    expect(find.text('1 pending joins'), findsOneWidget);

    await tester.pumpWidget(
      MaterialApp(
        theme: ackTierTheme(Brightness.light),
        home: Scaffold(
          body: MobileNodeOverview(
            status: {
              'ready': true,
              'running': true,
              'connected': true,
              'authorized': true,
              'nodeStatus': {
                'networkMode': 'decentralized',
                'decentralized': {
                  'enabled': true,
                  'isAdmin': false,
                  'networkId': 'net_alpha',
                  'policyVersion': 4,
                  'pendingApproval': true,
                  'pendingJoins': <Json>[],
                  'relays': <String>[],
                },
                'peers': <Json>[],
              },
            },
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('Zero-Center P2P'), findsOneWidget);
    expect(find.text('Member · v4'), findsOneWidget);
    expect(find.text('Pending approval'), findsOneWidget);
  });
}
