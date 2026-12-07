import 'dart:convert';
import 'dart:io';

import 'package:acktier_app/acktier.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

Widget _wrapApp(Widget child, {Locale? locale}) => MaterialApp(
  theme: ackTierTheme(Brightness.light),
  locale: locale,
  localizationsDelegates: GlobalMaterialLocalizations.delegates,
  supportedLocales: const [Locale('en'), Locale('zh')],
  home: Scaffold(body: SingleChildScrollView(child: child)),
);

class _FakeExitUpstreamBackend extends LocalNodeBackend {
  _FakeExitUpstreamBackend({Json? initialUpstream})
    : upstream =
          initialUpstream ??
          const {
            'enabled': false,
            'mode': 'random',
            'sub2proxy': '',
            'proxies': <String>[],
            'poolSize': 0,
            'activeProxy': '',
            'activeNodeName': '',
            'activePool': '',
            'activeGroup': '',
            'activeExitIp': '',
            'activeCountry': '',
            'dnsServers': <String>[],
            'lastRefresh': '',
            'lastError': '',
          };

  Json upstream;
  final calls = <({String method, Json? body})>[];

  @override
  Future<Json> status() async => {
    'state': 'Running',
    'networkAuthorized': true,
    'selfName': 'desktop-exit-host',
    'ipv4': '10.77.0.8',
    'peers': const <Json>[],
    'exitUpstream': Json.from(upstream),
  };

  @override
  Future<Json> exitUpstreamStatus() async {
    calls.add((method: 'exitUpstreamStatus', body: null));
    return Json.from(upstream);
  }

  @override
  Future<Json> setExitUpstream(Json body) async {
    calls.add((method: 'setExitUpstream', body: Json.from(body)));
    final sub2proxy = '${body['sub2proxy'] ?? ''}'.trim();
    final proxies = (body['proxies'] as List? ?? const [])
        .map((e) => '$e'.trim())
        .where((e) => e.isNotEmpty)
        .toList();
    if (sub2proxy.isEmpty && proxies.isEmpty) {
      upstream = {
        'enabled': false,
        'mode': 'random',
        'sub2proxy': '',
        'proxies': <String>[],
        'poolSize': 0,
        'activeProxy': '',
        'activeNodeName': '',
        'activePool': '',
        'activeGroup': '',
        'activeExitIp': '',
        'activeCountry': '',
        'dnsServers': <String>[],
        'lastRefresh': '',
        'lastError': '',
      };
      return Json.from(upstream);
    }
    upstream = {
      'enabled': true,
      'mode': body['mode'] ?? 'random',
      'sub2proxy': sub2proxy,
      'proxies': proxies,
      'poolSize': 4,
      'activeProxy': 'socks5://alice:s3cr3t@127.0.0.1:20001',
      'activeNodeName': '美国 03 | 专线',
      'activePool': 'pool-美国节点',
      'activeGroup': '美国节点',
      'activeExitIp': '203.0.113.10',
      'activeCountry': 'US',
      'dnsServers': body['dnsServers'] ?? const <String>[],
      'lastRefresh': '2026-12-07T13:37:00Z',
      'lastError': '',
    };
    return Json.from(upstream);
  }

  @override
  Future<Json> rotateExitUpstream() async {
    calls.add((method: 'rotateExitUpstream', body: const {}));
    upstream = {
      ...upstream,
      'activeProxy': 'socks5://127.0.0.1:20002',
      'activeNodeName': '日本 07 | IEPL',
      'activePool': 'pool-日本节点',
      'activeGroup': '日本节点',
      'activeExitIp': '198.51.100.77',
      'activeCountry': 'JP',
      'lastRefresh': '2026-12-07T13:38:00Z',
    };
    return Json.from(upstream);
  }
}

void main() {
  test('redactProxyUrl masks embedded credentials safely', () {
    expect(
      redactProxyUrl('socks5://alice:s3cr3t@127.0.0.1:20001'),
      'socks5://alice:***@127.0.0.1:20001',
    );
    expect(
      redactProxyUrl('socks5://tokenonly@127.0.0.1:20001'),
      'socks5://***@127.0.0.1:20001',
    );
    expect(
      redactProxyUrl('socks5://user:p@ss@[::1]:1080'),
      'socks5://user:***@[::1]:1080',
    );
    expect(
      redactProxyUrl('socks5://127.0.0.1:20001'),
      'socks5://127.0.0.1:20001',
    );
  });

  test('LocalNodeClient calls exit-upstream LocalAPI endpoints with auth', () async {
    final prevOverrides = HttpOverrides.current;
    HttpOverrides.global = null;
    addTearDown(() => HttpOverrides.global = prevOverrides);

    final received =
        <({String method, String path, String? auth, Json? body})>[];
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
      final responseBody = switch ((req.method, req.uri.path)) {
        ('GET', '/local/v1/exit-upstream') => {
          'enabled': true,
          'mode': 'random',
          'sub2proxy': 'http://127.0.0.1:38470/proxies.json?alive=1',
          'proxies': ['socks5://127.0.0.1:20000'],
          'poolSize': 4,
          'activeProxy': 'socks5://127.0.0.1:20001',
          'activeNodeName': '美国 03 | 专线',
          'activePool': 'pool-美国节点',
          'activeGroup': '美国节点',
          'activeExitIp': '203.0.113.10',
          'activeCountry': 'US',
          'dnsServers': ['1.1.1.1:53', '8.8.8.8:53'],
          'lastRefresh': '2026-12-07T13:37:00Z',
          'lastError': '',
        },
        ('PUT', '/local/v1/exit-upstream') => {
          'enabled': true,
          'mode': decoded?['mode'] ?? 'random',
          'sub2proxy': decoded?['sub2proxy'] ?? '',
          'proxies': decoded?['proxies'] ?? const <String>[],
          'poolSize': 4,
          'activeProxy': 'socks5://127.0.0.1:20001',
          'dnsServers': decoded?['dnsServers'] ?? const <String>[],
        },
        ('POST', '/local/v1/exit-upstream/rotate') => {
          'enabled': true,
          'mode': 'random',
          'poolSize': 4,
          'activeProxy': 'socks5://127.0.0.1:20002',
          'activeExitIp': '198.51.100.22',
          'activeCountry': 'JP',
        },
        _ => <String, dynamic>{},
      };
      req.response.write(jsonEncode(responseBody));
      await req.response.close();
    });

    final client = LocalNodeClient(
      baseUrl: 'http://127.0.0.1:${server.port}',
      token: 'upstream-secret-token',
    );
    addTearDown(client.close);

    final status = await client.exitUpstreamStatus();
    expect(status['enabled'], isTrue);
    expect(status['poolSize'], 4);
    expect(status['activeExitIp'], '203.0.113.10');

    final applied = await client.setExitUpstream({
      'proxies': ['socks5://127.0.0.1:20000'],
      'sub2proxy': 'http://127.0.0.1:38470',
      'mode': 'random',
      'dnsServers': ['1.1.1.1:53', '8.8.8.8:53'],
    });
    expect(applied['enabled'], isTrue);
    expect(applied['sub2proxy'], 'http://127.0.0.1:38470');

    final rotated = await client.rotateExitUpstream();
    expect(rotated['activeProxy'], 'socks5://127.0.0.1:20002');
    expect(rotated['activeCountry'], 'JP');

    expect(received, hasLength(3));
    expect(received[0].method, 'GET');
    expect(received[0].path, '/local/v1/exit-upstream');
    expect(received[0].auth, 'Bearer upstream-secret-token');

    expect(received[1].method, 'PUT');
    expect(received[1].path, '/local/v1/exit-upstream');
    expect(received[1].auth, 'Bearer upstream-secret-token');
    expect(received[1].body?['sub2proxy'], 'http://127.0.0.1:38470');
    expect(received[1].body?['mode'], 'random');
    expect(received[1].body?['proxies'], ['socks5://127.0.0.1:20000']);
    expect(received[1].body?['dnsServers'], ['1.1.1.1:53', '8.8.8.8:53']);

    expect(received[2].method, 'POST');
    expect(received[2].path, '/local/v1/exit-upstream/rotate');
    expect(received[2].auth, 'Bearer upstream-secret-token');
    expect(received[2].body, isEmpty);
  });

  testWidgets(
    'ExitUpstreamCard saves sub2proxy + random mode, renders active metadata, rotates, and clears',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1280, 1000));
      addTearDown(() => tester.binding.setSurfaceSize(null));

      final backend = _FakeExitUpstreamBackend();
      await tester.pumpWidget(
        _wrapApp(
          ExitUpstreamCard(
            status: backend.upstream,
            onApply: backend.setExitUpstream,
            onRotate: backend.rotateExitUpstream,
          ),
        ),
      );

      // Initially disabled: Random switch and Clear upstream are disabled.
      expect(find.text('Exit upstream proxy'), findsOneWidget);
      expect(find.text('Not configured'), findsOneWidget);
      final rotateBtnBefore = tester.widget<OutlinedButton>(
        find.byKey(const ValueKey('exit_upstream_rotate')),
      );
      final clearBtnBefore = tester.widget<OutlinedButton>(
        find.byKey(const ValueKey('exit_upstream_clear')),
      );
      expect(rotateBtnBefore.onPressed, isNull);
      expect(clearBtnBefore.onPressed, isNull);

      // Enter sub2proxy URL, optional SOCKS5 proxy, and DNS servers.
      await tester.enterText(
        find.descendant(
          of: find.byKey(const ValueKey('exit_upstream_sub2proxy')),
          matching: find.byType(TextField),
        ),
        'http://127.0.0.1:38470',
      );
      await tester.enterText(
        find.descendant(
          of: find.byKey(const ValueKey('exit_upstream_proxies')),
          matching: find.byType(TextField),
        ),
        'socks5://127.0.0.1:20000',
      );
      await tester.enterText(
        find.descendant(
          of: find.byKey(const ValueKey('exit_upstream_dns')),
          matching: find.byType(TextField),
        ),
        '1.1.1.1:53, 8.8.8.8:53',
      );

      await tester.tap(find.byKey(const ValueKey('exit_upstream_apply')));
      await tester.pumpAndSettle();

      expect(backend.calls, hasLength(1));
      expect(backend.calls.first.method, 'setExitUpstream');
      expect(backend.calls.first.body, {
        'proxies': ['socks5://127.0.0.1:20000'],
        'sub2proxy': 'http://127.0.0.1:38470',
        'mode': 'random',
        'dnsServers': ['1.1.1.1:53', '8.8.8.8:53'],
      });

      // Active status banner renders pool size, redacted proxy, and node metadata.
      expect(find.text('Active'), findsWidgets);
      expect(find.text('4 proxies'), findsOneWidget);
      expect(find.text('socks5://alice:***@127.0.0.1:20001'), findsOneWidget);
      expect(find.textContaining('s3cr3t'), findsNothing);
      expect(find.text('美国 03 | 专线'), findsOneWidget);
      expect(find.text('pool-美国节点'), findsOneWidget);
      expect(find.text('美国节点'), findsOneWidget);
      expect(find.text('203.0.113.10 (US)'), findsOneWidget);
      expect(find.text('Exit upstream proxy updated'), findsOneWidget);

      // Click Random switch -> calls rotateExitUpstream and updates active node.
      final rotateBtn = find.byKey(const ValueKey('exit_upstream_rotate'));
      await tester.ensureVisible(rotateBtn);
      await tester.pumpAndSettle();
      await tester.tap(rotateBtn);
      await tester.pumpAndSettle();

      expect(backend.calls, hasLength(2));
      expect(backend.calls[1].method, 'rotateExitUpstream');
      expect(find.text('socks5://127.0.0.1:20002'), findsOneWidget);
      expect(find.text('日本 07 | IEPL'), findsOneWidget);
      expect(find.text('198.51.100.77 (JP)'), findsOneWidget);
      expect(find.text('Switched to a new upstream proxy'), findsOneWidget);

      // Click Clear upstream -> sends empty payload and disables upstream.
      final clearBtn = find.byKey(const ValueKey('exit_upstream_clear'));
      await tester.ensureVisible(clearBtn);
      await tester.pumpAndSettle();
      await tester.tap(clearBtn);
      await tester.pumpAndSettle();

      expect(backend.calls, hasLength(3));
      expect(backend.calls[2].method, 'setExitUpstream');
      expect(backend.calls[2].body, isEmpty);
      expect(find.text('Not configured'), findsOneWidget);
      expect(find.text('Exit upstream proxy cleared'), findsOneWidget);
      final rotateBtnAfter = tester.widget<OutlinedButton>(
        find.byKey(const ValueKey('exit_upstream_rotate')),
      );
      expect(rotateBtnAfter.onPressed, isNull);
    },
  );

  testWidgets('ExitUpstreamCard shows lastError and handles apply/rotate failures without false success', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1280, 1000));
    addTearDown(() => tester.binding.setSurfaceSize(null));

    await tester.pumpWidget(
      _wrapApp(
        ExitUpstreamCard(
          status: const {
            'enabled': true,
            'mode': 'random',
            'sub2proxy': 'http://127.0.0.1:38470',
            'poolSize': 2,
            'activeProxy': 'socks5://127.0.0.1:20001',
            'lastError': 'sub2proxy feed timed out',
          },
          onApply: (_) async =>
              throw const AppFailure('local_api_error', 'invalid proxy scheme'),
          onRotate: () async =>
              throw const AppFailure('local_api_error', 'no healthy proxy'),
        ),
      ),
    );

    expect(find.text('sub2proxy feed timed out'), findsOneWidget);

    await tester.tap(find.byKey(const ValueKey('exit_upstream_apply')));
    await tester.pumpAndSettle();

    expect(find.text('invalid proxy scheme'), findsWidgets);
    expect(find.text('Exit upstream proxy updated'), findsNothing);
    expect(find.text('socks5://127.0.0.1:20001'), findsOneWidget);

    final rotateBtn = find.byKey(const ValueKey('exit_upstream_rotate'));
    await tester.ensureVisible(rotateBtn);
    await tester.pumpAndSettle();
    await tester.tap(rotateBtn);
    await tester.pumpAndSettle();

    expect(find.text('no healthy proxy'), findsWidgets);
    expect(find.text('Switched to a new upstream proxy'), findsNothing);
  });

  testWidgets('upstream status distinguishes a fixed exit, per-flow and an external clear', (tester) async {
    await tester.binding.setSurfaceSize(const Size(1280, 1000));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    Future<void> show(Json? status) async {
      await tester.pumpWidget(_wrapApp(ExitUpstreamCard(
        status: status,
        onApply: (_) async => null,
        onRotate: () async => null,
      )));
      await tester.pumpAndSettle();
    }

    final fixed = <String, dynamic>{
      'enabled': true, 'mode': 'random', 'poolSize': 1, 'activeExitIp': '192.0.2.42',
    };
    final rotate = find.byKey(const ValueKey('exit_upstream_rotate'));
    await show(fixed);
    expect(find.text('192.0.2.42'), findsOneWidget);
    expect(tester.widget<OutlinedButton>(rotate).onPressed, isNull);

    await show({...fixed, 'mode': 'per-flow', 'poolSize': 3});
    expect(find.text('Assigned per connection; no fixed IP'), findsOneWidget);
    expect(find.text('192.0.2.42'), findsNothing);
    expect(tester.widget<OutlinedButton>(rotate).onPressed, isNull);

    await show(null);
    expect(find.text('Not configured'), findsOneWidget);
    expect(find.text('Assigned per connection; no fixed IP'), findsNothing);
  });

  testWidgets('ExitUpstreamCard renders Chinese localization cleanly', (
    tester,
  ) async {
    await tester.pumpWidget(
      _wrapApp(
        ExitUpstreamCard(
          status: const {
            'enabled': true,
            'mode': 'random',
            'sub2proxy': 'http://127.0.0.1:38470',
            'poolSize': 4,
            'activeProxy': 'socks5://127.0.0.1:20001',
            'activeNodeName': '美国 03 | 专线',
            'activePool': 'pool-美国节点',
            'activeGroup': '美国节点',
            'activeExitIp': '203.0.113.10',
            'activeCountry': 'US',
          },
          onApply: (body) async => body,
          onRotate: () async => const {},
        ),
        locale: const Locale('zh'),
      ),
    );

    expect(find.text('出口上游代理'), findsOneWidget);
    expect(find.text('4 个代理'), findsOneWidget);
    expect(find.text('当前代理'), findsOneWidget);
    expect(find.text('当前节点'), findsOneWidget);
    expect(find.text('代理池'), findsOneWidget);
    expect(find.text('节点分组'), findsOneWidget);
    expect(find.text('出口 IP（订阅上报）'), findsOneWidget);
    expect(find.text('sub2proxy 接口地址'), findsOneWidget);
    expect(find.text('SOCKS5 代理地址'), findsOneWidget);
    expect(find.text('代理池策略'), findsOneWidget);
    expect(find.text('固定随机（支持一键换 IP）'), findsOneWidget);
    expect(find.text('上游 DNS 服务器'), findsOneWidget);
    expect(find.text('保存并生效'), findsOneWidget);
    expect(find.text('随机切换节点'), findsOneWidget);
    expect(find.text('清除上游代理'), findsOneWidget);
  });

  testWidgets('LocalNodeConsole gates ExitUpstreamCard by NodeCapability.exitNode', (
    tester,
  ) async {
    final backend = _FakeExitUpstreamBackend();
    await tester.pumpWidget(
      MaterialApp(
        theme: ackTierTheme(Brightness.light),
        localizationsDelegates: GlobalMaterialLocalizations.delegates,
        supportedLocales: const [Locale('en'), Locale('zh')],
        home: LocalNodeConsole(
          client: backend,
          capabilities: const {NodeCapability.nodes, NodeCapability.exitNode},
          autoPoll: false,
        ),
      ),
    );
    await tester.pumpAndSettle();

    await tester.tap(find.text('Config').first);
    await tester.pumpAndSettle();

    expect(find.byType(ExitUpstreamCard), findsOneWidget);

    await tester.pumpWidget(
      MaterialApp(
        theme: ackTierTheme(Brightness.light),
        localizationsDelegates: GlobalMaterialLocalizations.delegates,
        supportedLocales: const [Locale('en'), Locale('zh')],
        home: LocalNodeConsole(
          client: backend,
          capabilities: const {
            NodeCapability.nodes,
            NodeCapability.decentralized,
          },
          autoPoll: false,
        ),
      ),
    );
    await tester.pumpAndSettle();

    await tester.tap(find.text('Config').first);
    await tester.pumpAndSettle();

    expect(find.byType(ExitUpstreamCard), findsNothing);
  });
}
