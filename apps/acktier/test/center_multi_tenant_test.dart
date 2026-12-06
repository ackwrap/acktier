import 'dart:convert';
import 'dart:io';

import 'package:acktier_app/acktier.dart';
import 'package:acktier_app/src/services/center.dart' show rows;
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

class _RecordedRequest {
  _RecordedRequest({
    required this.method,
    required this.path,
    required this.headers,
    required this.bodyText,
  });

  final String method;
  final String path;
  final Map<String, String> headers;
  final String bodyText;

  Json? get jsonBody =>
      bodyText.isEmpty ? null : jsonDecode(bodyText) as Json;
}

class _FakeCenterServer {
  _FakeCenterServer._(this._server);

  final HttpServer _server;
  final List<_RecordedRequest> requests = [];
  bool multiTenant = true;
  bool strictSingleTenantLogin = false;
  String activeCsrf = 'csrf-token-1';
  String storageDriver = 'postgres';
  String defaultTenantId = 'default';
  Map<String, Json> tenants = {
    'default': {
      'id': 'default',
      'slug': 'default',
      'name': 'Default Network',
      'networkId': 'net-default-001',
      'status': 'active',
      'ownerMode': 'managed',
      'setupPending': false,
      'nodeCount': 2,
      'onlineNodes': 1,
      'maxNodes': 0,
      'maxRelayMbps': 0,
    },
    'acme': {
      'id': 'acme',
      'slug': 'acme',
      'name': 'Acme Corp',
      'networkId': 'net-acme-002',
      'status': 'active',
      'ownerMode': 'managed',
      'setupPending': false,
      'nodeCount': 5,
      'onlineNodes': 4,
      'maxNodes': 20,
      'maxRelayMbps': 250.5,
    },
  };
  Map<String, List<Json>> tenantNodes = {
    'default': [
      {'nodeKey': 'nk-def-1', 'hostname': 'default-gateway', 'status': 'member', 'online': true},
    ],
    'acme': [
      {'nodeKey': 'nk-acme-1', 'hostname': 'acme-edge-01', 'status': 'member', 'online': true},
      {'nodeKey': 'nk-acme-2', 'hostname': 'acme-db-02', 'status': 'member', 'online': false},
    ],
  };
  Map<String, List<Json>> tenantKeys = {
    'default': [
      {'id': 'key-def-1', 'label': 'default-bootstrap', 'state': 'active'},
    ],
    'acme': [
      {'id': 'key-acme-1', 'label': 'acme-fleet-key', 'state': 'active'},
    ],
  };

  Uri get origin => Uri.parse('http://127.0.0.1:${_server.port}');

  static Future<_FakeCenterServer> start() async {
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    final fake = _FakeCenterServer._(server);
    server.listen(fake._handle);
    return fake;
  }

  Future<void> close() => _server.close(force: true);

  Json _sessionPayload(String? requestedTenant, {String username = 'admin'}) {
    if (!multiTenant) {
      return {
        'authenticated': true,
        'csrf': activeCsrf,
        'ownerMode': 'managed',
        'nodeControlUrl': 'https://node.example.com:8443',
      };
    }
    final activeId =
        (requestedTenant != null && tenants.containsKey(requestedTenant))
        ? requestedTenant
        : defaultTenantId;
    final active = tenants[activeId] ?? tenants.values.first;
    return {
      'authenticated': true,
      'csrf': activeCsrf,
      'ownerMode': active['ownerMode'],
      'nodeControlUrl': 'https://node.example.com:8443',
      'multiTenant': true,
      'storageDriver': storageDriver,
      'activeTenantId': activeId,
      'defaultTenantId': defaultTenantId,
      'user': {
        'id': 'u-$username',
        'username': username,
        'role': username == 'tenant-op' ? 'tenant_admin' : 'super_admin',
      },
      'tenants': tenants.values.toList(),
    };
  }

  String _lastUsername = 'admin';

  Future<void> _handle(HttpRequest req) async {
    final bodyText = await utf8.decoder.bind(req).join();
    final flatHeaders = <String, String>{};
    req.headers.forEach((name, values) {
      flatHeaders[name.toLowerCase()] = values.join(', ');
    });
    requests.add(
      _RecordedRequest(
        method: req.method,
        path: req.uri.path,
        headers: flatHeaders,
        bodyText: bodyText,
      ),
    );

    final path = req.uri.path;
    final tenantHeader = req.headers.value(CenterClient.tenantHeader);

    Future<void> sendJson(int status, Object? payload) async {
      req.response.statusCode = status;
      req.response.headers.contentType = ContentType.json;
      if (payload != null) {
        req.response.write(jsonEncode(payload));
      }
      await req.response.close();
    }

    if (req.method == 'POST' && path == '/admin/api/login') {
      final map = jsonDecode(bodyText) as Json;
      if (strictSingleTenantLogin) {
        final unknown = map.keys.where((k) => k != 'password').toList();
        if (unknown.isNotEmpty) {
          await sendJson(400, {
            'error': {
              'code': 'invalid_request',
              'message': 'json: unknown field "${unknown.first}"',
            },
          });
          return;
        }
      }
      _lastUsername = (map['username'] as String?)?.trim().isNotEmpty == true
          ? (map['username'] as String).trim()
          : 'admin';
      final cookie = Cookie('acktier_admin', 'sess-cookie-1')
        ..path = '/admin/'
        ..httpOnly = true;
      req.response.cookies.add(cookie);
      await sendJson(200, _sessionPayload(null, username: _lastUsername));
      return;
    }

    if (req.method == 'GET' && path == '/admin/api/session') {
      if (tenantHeader != null && !tenants.containsKey(tenantHeader)) {
        await sendJson(404, {
          'error': {'code': 'tenant_not_found'},
        });
        return;
      }
      await sendJson(
        200,
        _sessionPayload(tenantHeader, username: _lastUsername),
      );
      return;
    }

    if (req.method == 'POST' && path == '/admin/api/logout') {
      await sendJson(200, {'ok': true});
      return;
    }

    if (req.method == 'GET' && path == '/admin/api/overview') {
      final tid = tenantHeader ?? defaultTenantId;
      await sendJson(200, {'nodeCount': (tenantNodes[tid] ?? const []).length});
      return;
    }

    if (req.method == 'GET' && path == '/admin/api/nodes') {
      final tid = tenantHeader ?? defaultTenantId;
      await sendJson(200, {'items': tenantNodes[tid] ?? const <Json>[]});
      return;
    }

    if (req.method == 'GET' && path == '/admin/api/keys') {
      final tid = tenantHeader ?? defaultTenantId;
      await sendJson(200, {'items': tenantKeys[tid] ?? const <Json>[]});
      return;
    }

    if (req.method == 'GET' && path == '/admin/api/tenants') {
      await sendJson(200, {
        'tenants': tenants.values.toList(),
        'defaultTenantId': defaultTenantId,
        'storageDriver': storageDriver,
      });
      return;
    }

    if (req.method == 'POST' && path == '/admin/api/tenants') {
      final map = jsonDecode(bodyText) as Json;
      final slug = map['slug'] as String;
      final created = <String, dynamic>{
        'id': 't-$slug',
        'slug': slug,
        'name': map['name'],
        'networkId': 'net-$slug-003',
        'status': 'active',
        'ownerMode': 'unbound',
        'setupPending': true,
        'nodeCount': 0,
        'onlineNodes': 0,
        'maxNodes': map['maxNodes'] ?? 0,
        'maxRelayMbps': map['maxRelayMbps'] ?? 0,
      };
      tenants[created['id'] as String] = created;
      await sendJson(201, {'tenant': created});
      return;
    }

    if (req.method == 'PATCH' && path.startsWith('/admin/api/tenants/')) {
      final id = Uri.decodeComponent(path.substring('/admin/api/tenants/'.length));
      final existing = tenants[id];
      if (existing == null) {
        await sendJson(404, {
          'error': {'code': 'tenant_not_found', 'message': 'not found'},
        });
        return;
      }
      final patch = jsonDecode(bodyText) as Json;
      final updated = <String, dynamic>{...existing, ...patch};
      tenants[id] = updated;
      await sendJson(200, {'tenant': updated});
      return;
    }

    if (req.method == 'DELETE' && path.startsWith('/admin/api/tenants/')) {
      final id = Uri.decodeComponent(path.substring('/admin/api/tenants/'.length));
      tenants.remove(id);
      await sendJson(200, {'deleted': id});
      return;
    }

    await sendJson(404, {
      'error': {'code': 'not_found', 'message': 'no route for $path'},
    });
  }
}

void main() {
  group('CenterClient multi-tenant & backward compatibility', () {
    HttpOverrides? previousOverrides;
    late _FakeCenterServer server;
    late CenterClient client;

    setUp(() async {
      previousOverrides = HttpOverrides.current;
      HttpOverrides.global = null;
      server = await _FakeCenterServer.start();
      client = CenterClient(server.origin, language: 'en');
    });

    tearDown(() async {
      client.close();
      await server.close();
      HttpOverrides.global = previousOverrides;
    });

    test(
      'password-only login omits username key for strict-JSON single-tenant servers',
      () async {
        server.multiTenant = false;
        server.strictSingleTenantLogin = true;

        final session = await client.login('secret-pass');
        expect(session.authenticated, isTrue);
        expect(session.mode, SigningMode.managed);
        expect(session.multiTenant, isFalse);
        expect(session.storageDriver, isEmpty);
        expect(session.activeTenantId, isEmpty);
        expect(session.defaultTenantId, isEmpty);
        expect(session.user, isNull);
        expect(session.tenants, isEmpty);
        expect(session.isSuperAdmin, isFalse);

        final loginReq = server.requests.single;
        expect(loginReq.jsonBody, equals({'password': 'secret-pass'}));
        expect(loginReq.jsonBody!.containsKey('username'), isFalse);

        // Whitespace-only username also omits the username field.
        await client.login('secret-pass', username: '   ');
        expect(server.requests.last.jsonBody, equals({'password': 'secret-pass'}));
        expect(server.requests.last.jsonBody!.containsKey('username'), isFalse);

        // Single-tenant requests do not attach X-AckTier-Tenant-ID.
        await client.call('GET', '/nodes');
        expect(
          server.requests.last.headers.containsKey('x-acktier-tenant-id'),
          isFalse,
        );
      },
    );

    test(
      'login with username sends both username and password and parses multi-tenant session',
      () async {
        final session = await client.login('secret-pass', username: ' alice ');

        final loginReq = server.requests.single;
        expect(
          loginReq.jsonBody,
          equals({'username': 'alice', 'password': 'secret-pass'}),
        );

        expect(session.authenticated, isTrue);
        expect(session.multiTenant, isTrue);
        expect(session.storageDriver, 'postgres');
        expect(session.activeTenantId, 'default');
        expect(session.defaultTenantId, 'default');
        expect(session.user, isNotNull);
        expect(session.user!.id, 'u-alice');
        expect(session.user!.username, 'alice');
        expect(session.user!.role, 'super_admin');
        expect(session.isSuperAdmin, isTrue);
        expect(session.tenants, hasLength(2));
        expect(session.hasMultipleTenants, isTrue);

        final acme = session.tenants.firstWhere((t) => t.id == 'acme');
        expect(acme.slug, 'acme');
        expect(acme.name, 'Acme Corp');
        expect(acme.networkId, 'net-acme-002');
        expect(acme.status, 'active');
        expect(acme.mode, SigningMode.managed);
        expect(acme.setupPending, isFalse);
        expect(acme.nodeCount, 5);
        expect(acme.onlineCount, 4);
        expect(acme.maxNodes, 20);
        expect(acme.maxRelayMbps, 250.5);

        // Client adopts activeTenantId returned by session.
        expect(client.activeTenantId, 'default');
      },
    );

    test(
      'activeTenantId attaches X-AckTier-Tenant-ID on tenant-scoped calls and supports tenant CRUD',
      () async {
        await client.login('secret-pass', username: 'admin');

        final switched = await client.session(tenantId: 'acme');
        expect(switched.activeTenantId, 'acme');
        expect(switched.activeTenant?.name, 'Acme Corp');
        expect(
          server.requests.last.headers['x-acktier-tenant-id'],
          'acme',
        );

        await expectLater(
          client.session(tenantId: 'removed'),
          throwsA(isA<AppFailure>()),
        );
        expect(client.activeTenantId, 'acme');
        final nodes = rows(await client.call('GET', '/nodes'));
        expect(
          server.requests.last.headers['x-acktier-tenant-id'],
          'acme',
        );
        expect(nodes.map((n) => n['hostname']), ['acme-edge-01', 'acme-db-02']);

        // Super-Admin tenant list omits tenant header.
        final listed = await client.listTenants();
        expect(listed.map((t) => t.slug), containsAll(['default', 'acme']));
        expect(
          server.requests.last.headers.containsKey('x-acktier-tenant-id'),
          isFalse,
        );

        // Create tenant.
        final created = await client.createTenant(
          slug: 'beta',
          name: 'Beta Ops',
          maxNodes: 25,
          maxRelayMbps: 120.5,
        );
        expect(created.id, 't-beta');
        expect(created.slug, 'beta');
        expect(created.name, 'Beta Ops');
        expect(created.maxNodes, 25);
        expect(created.maxRelayMbps, 120.5);
        expect(created.setupPending, isTrue);
        expect(server.requests.last.headers['x-csrf-token'], server.activeCsrf);
        expect(
          server.requests.last.jsonBody,
          equals({
            'slug': 'beta',
            'name': 'Beta Ops',
            'maxNodes': 25,
            'maxRelayMbps': 120.5,
          }),
        );

        // Update tenant.
        final updated = await client.updateTenant(
          't-beta',
          name: 'Beta Prod',
          status: 'suspended',
          maxNodes: 50,
          maxRelayMbps: 0,
        );
        expect(updated.name, 'Beta Prod');
        expect(updated.isSuspended, isTrue);
        expect(updated.maxNodes, 50);
        expect(updated.maxRelayMbps, 0);
        expect(server.requests.last.method, 'PATCH');
        expect(server.requests.last.path, '/admin/api/tenants/t-beta');

        // Delete tenant.
        client.activeTenantId = 't-beta';
        await client.deleteTenant('t-beta');
        expect(server.requests.last.method, 'DELETE');
        expect(server.requests.last.path, '/admin/api/tenants/t-beta');
        expect(client.activeTenantId, isNull);

        // Clearing activeTenantId stops sending the tenant header.
        client.activeTenantId = '   ';
        await client.call('GET', '/keys');
        expect(
          server.requests.last.headers.containsKey('x-acktier-tenant-id'),
          isFalse,
        );
      },
    );
  });

  group('CenterAdminConsole widget', () {
    HttpOverrides? previousOverrides;
    late _FakeCenterServer server;

    setUp(() async {
      previousOverrides = HttpOverrides.current;
      HttpOverrides.global = null;
      server = await _FakeCenterServer.start();
    });

    tearDown(() async {
      await server.close();
      HttpOverrides.global = previousOverrides;
    });

    testWidgets(
      'supports password-only single-tenant login and multi-tenant switching with zh l10n',
      (tester) async {
        final client = CenterClient(server.origin, language: 'en');
        addTearDown(client.close);

        await tester.binding.setSurfaceSize(const Size(900, 1400));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        // 1. Password-only single-tenant sign in omits username key.
        server.multiTenant = false;
        server.strictSingleTenantLogin = true;
        await tester.pumpWidget(
          MaterialApp(
            theme: ackTierTheme(Brightness.light),
            localizationsDelegates: GlobalMaterialLocalizations.delegates,
            supportedLocales: const [Locale('en'), Locale('zh')],
            home: Scaffold(body: CenterAdminConsole(client: client)),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.text('Username (optional)'), findsOneWidget);
        Finder fieldByLabel(String label) => find.descendant(
          of: find.widgetWithText(CockpitField, label),
          matching: find.byType(TextField),
        );
        await tester.enterText(
          fieldByLabel('Administrator password'),
          'single-pass',
        );
        Future<void> pumpUntil(bool Function() condition) async {
          final deadline = DateTime.now().add(const Duration(seconds: 3));
          while (!condition() && DateTime.now().isBefore(deadline)) {
            await tester.runAsync(
              () => Future<void>.delayed(const Duration(milliseconds: 20)),
            );
            await tester.pump();
          }
          await tester.runAsync(
            () => Future<void>.delayed(const Duration(milliseconds: 40)),
          );
          await tester.pumpAndSettle();
        }

        await tester.tap(find.text('Sign in'));
        await tester.pump();
        await pumpUntil(
          () => server.requests.any((r) => r.path == '/admin/api/keys'),
        );

        expect(
          server.requests.first.jsonBody,
          equals({'password': 'single-pass'}),
        );
        expect(find.text('Single-tenant'), findsOneWidget);
        expect(find.byKey(const Key('center-tenant-selector')), findsNothing);
        expect(find.text('default-gateway'), findsOneWidget);

        // Sign out and switch server to multi-tenant with Chinese locale.
        await tester.tap(find.text('Sign out'));
        await tester.pump();
        await pumpUntil(
          () => server.requests.any((r) => r.path == '/admin/api/logout'),
        );

        server.multiTenant = true;
        server.strictSingleTenantLogin = false;
        server.requests.clear();

        await tester.pumpWidget(
          MaterialApp(
            locale: const Locale('zh'),
            theme: ackTierTheme(Brightness.light),
            localizationsDelegates: GlobalMaterialLocalizations.delegates,
            supportedLocales: const [Locale('en'), Locale('zh')],
            home: Scaffold(body: CenterAdminConsole(client: client)),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.text('用户名（可选）'), findsOneWidget);
        expect(find.text('管理员密码'), findsOneWidget);

        await tester.enterText(fieldByLabel('用户名（可选）'), 'alice');
        await tester.enterText(fieldByLabel('管理员密码'), 'multi-pass');
        await tester.tap(find.text('登录'));
        await tester.pump();
        await pumpUntil(
          () => server.requests.any((r) => r.path == '/admin/api/keys'),
        );

        expect(
          server.requests.first.jsonBody,
          equals({'username': 'alice', 'password': 'multi-pass'}),
        );
        expect(find.textContaining('超级管理员'), findsOneWidget);
        expect(find.text('当前租户'), findsOneWidget);
        expect(find.text('新建租户'), findsOneWidget);
        expect(find.text('default-gateway'), findsOneWidget);

        // Switch active tenant to acme via the selector dropdown.
        server.requests.clear();
        await tester.tap(find.byKey(const Key('center-tenant-selector')));
        await tester.pumpAndSettle();
        await tester.tap(find.textContaining('Acme Corp').last);
        await tester.pump(const Duration(milliseconds: 300));
        await pumpUntil(
          () => server.requests.any(
            (r) =>
                r.path == '/admin/api/keys' &&
                r.headers['x-acktier-tenant-id'] == 'acme',
          ),
        );

        expect(client.activeTenantId, 'acme');
        expect(
          server.requests
              .map(
                (r) =>
                    '${r.method} ${r.path} tenant=${r.headers['x-acktier-tenant-id']}',
              )
              .toList(),
          contains('GET /admin/api/keys tenant=acme'),
        );
        expect(find.text('acme-edge-01'), findsOneWidget);
        expect(find.text('acme-fleet-key'), findsOneWidget);
      },
    );
  });
}
