import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

typedef Json = Map<String, dynamic>;

String prettyJson(Object? value) =>
    const JsonEncoder.withIndent('  ').convert(value);

List<Json> rows(Object? value) {
  if (value == null) return [];
  final records = value is Json ? value['items'] : value;
  return (records as List? ?? []).cast<Json>();
}

bool isNonLoopbackPlainHttpUrl(String input) {
  final uri = Uri.tryParse(input.trim());
  if (uri == null || uri.scheme.toLowerCase() != 'http') return false;
  final host = uri.host.toLowerCase();
  if (host.isEmpty) return false;
  return !['127.0.0.1', '::1', 'localhost'].contains(host);
}

Uri centerOrigin(String input, {bool allowInsecureHttp = false}) {
  final uri = Uri.tryParse(input.trim());
  if (uri == null ||
      !uri.hasAuthority ||
      uri.host.isEmpty ||
      uri.authority.contains('@') ||
      uri.hasQuery ||
      uri.hasFragment ||
      !['', '/', '/admin', '/admin/'].contains(uri.path) ||
      (uri.scheme != 'https' && uri.scheme != 'http')) {
    throw const AppFailure('invalid_address');
  }
  if (uri.scheme == 'http' &&
      !allowInsecureHttp &&
      !['127.0.0.1', '::1', 'localhost'].contains(uri.host.toLowerCase())) {
    throw const AppFailure('insecure_http_disabled');
  }
  return uri.replace(path: '');
}

class AppFailure implements Exception {
  const AppFailure(this.code, [this.detail]);
  final String code;
  final String? detail;

  @override
  String toString() => detail ?? code;
}

enum SigningMode { unbound, waiting, managed, observer, unknown }

SigningMode parseSigningMode(String? raw) => switch (raw) {
  'unbound' => SigningMode.unbound,
  'trusted-node-waiting' => SigningMode.waiting,
  'managed' => SigningMode.managed,
  'trusted-node' => SigningMode.observer,
  _ => SigningMode.unknown,
};

class CenterUser {
  const CenterUser({
    required this.id,
    required this.username,
    required this.role,
  });

  factory CenterUser.fromJson(Json json) => CenterUser(
    id: (json['id'] as String?) ?? '',
    username: (json['username'] as String?) ?? '',
    role: (json['role'] as String?) ?? '',
  );

  final String id;
  final String username;
  final String role;

  bool get isSuperAdmin => role == 'super_admin';
  bool get isTenantAdmin => role == 'tenant_admin';

  Json toJson() => {'id': id, 'username': username, 'role': role};
}

class CenterTenantSummary {
  const CenterTenantSummary({
    required this.id,
    required this.slug,
    required this.name,
    this.networkId = '',
    this.status = 'active',
    this.ownerMode = '',
    this.setupPending = false,
    this.nodeCount = 0,
    this.onlineCount = 0,
    this.maxNodes = 0,
    this.maxRelayMbps = 0,
  });

  factory CenterTenantSummary.fromJson(Json json) => CenterTenantSummary(
    id: (json['id'] as String?) ?? '',
    slug: (json['slug'] as String?) ?? '',
    name: (json['name'] as String?) ?? '',
    networkId: (json['networkId'] as String?) ?? '',
    status: (json['status'] as String?) ?? 'active',
    ownerMode: (json['ownerMode'] as String?) ?? '',
    setupPending:
        json['setupPending'] == true ||
        json['ownerMode'] == 'unbound' ||
        json['ownerMode'] == 'trusted-node-waiting',
    nodeCount: (json['nodeCount'] as num?)?.toInt() ?? 0,
    onlineCount: (json['onlineNodes'] as num?)?.toInt() ?? 0,
    maxNodes: (json['maxNodes'] as num?)?.toInt() ?? 0,
    maxRelayMbps: (json['maxRelayMbps'] as num?)?.toDouble() ?? 0,
  );

  final String id;
  final String slug;
  final String name;
  final String networkId;
  final String status;
  final String ownerMode;
  final bool setupPending;
  final int nodeCount;
  final int onlineCount;
  final int maxNodes;
  final double maxRelayMbps;

  SigningMode get mode => parseSigningMode(ownerMode);
  bool get isSuspended => status == 'suspended';
  String get displayLabel =>
      name.isNotEmpty ? name : (slug.isNotEmpty ? slug : id);

  Json toJson() => {
    'id': id,
    'slug': slug,
    'name': name,
    'networkId': networkId,
    'status': status,
    'ownerMode': ownerMode,
    'setupPending': setupPending,
    'nodeCount': nodeCount,
    'onlineNodes': onlineCount,
    'maxNodes': maxNodes,
    'maxRelayMbps': maxRelayMbps,
  };
}

class CenterSession {
  const CenterSession(
    this.authenticated,
    this.mode, {
    this.nodeControlUrl,
    this.multiTenant = false,
    this.storageDriver = '',
    this.activeTenantId = '',
    this.defaultTenantId = '',
    this.user,
    this.tenants = const [],
  });

  factory CenterSession.fromJson(Json json) {
    final rawUser = json['user'];
    final rawTenants = json['tenants'];
    return CenterSession(
      json['authenticated'] == true,
      parseSigningMode(json['ownerMode'] as String?),
      nodeControlUrl: json['nodeControlUrl'] as String?,
      multiTenant: json['multiTenant'] == true,
      storageDriver: (json['storageDriver'] as String?) ?? '',
      activeTenantId: (json['activeTenantId'] as String?) ?? '',
      defaultTenantId: (json['defaultTenantId'] as String?) ?? '',
      user: rawUser is Json ? CenterUser.fromJson(rawUser) : null,
      tenants: rawTenants is List
          ? [
              for (final item in rawTenants)
                if (item is Json) CenterTenantSummary.fromJson(item),
            ]
          : const [],
    );
  }

  final bool authenticated;
  final SigningMode mode;
  final String? nodeControlUrl;
  final bool multiTenant;
  final String storageDriver;
  final String activeTenantId;
  final String defaultTenantId;
  final CenterUser? user;
  final List<CenterTenantSummary> tenants;

  bool get managed => mode == SigningMode.managed;
  bool get needsSetup =>
      mode == SigningMode.unbound || mode == SigningMode.waiting;
  bool get isSuperAdmin => user?.isSuperAdmin == true;
  bool get hasMultipleTenants => tenants.length > 1;

  CenterTenantSummary? get activeTenant {
    final target = activeTenantId.isNotEmpty ? activeTenantId : defaultTenantId;
    if (target.isEmpty) return tenants.isEmpty ? null : tenants.first;
    for (final tenant in tenants) {
      if (tenant.id == target || tenant.slug == target) return tenant;
    }
    return null;
  }
}

class CenterClient {
  CenterClient(this.origin, {required this.language, this.onSessionExpired}) {
    _http.findProxy = (_) => 'DIRECT';
    _http.connectionTimeout = const Duration(seconds: 10);
  }

  static const tenantHeader = 'X-AckTier-Tenant-ID';

  final Uri origin;
  String language;
  final void Function()? onSessionExpired;
  final _http = HttpClient();
  Cookie? _cookie;
  String? _csrf;
  String? _activeTenantId;

  bool get authenticated => _cookie != null;

  String? get activeTenantId => _activeTenantId;
  set activeTenantId(String? value) {
    final trimmed = value?.trim();
    _activeTenantId = (trimmed == null || trimmed.isEmpty) ? null : trimmed;
  }

  Future<CenterSession> login(String password, {String? username}) async {
    final trimmedUsername = username?.trim() ?? '';
    final body = <String, dynamic>{
      if (trimmedUsername.isNotEmpty) 'username': trimmedUsername,
      'password': password,
    };
    return _session(
      await call('POST', '/login', body: body, includeTenant: false),
    );
  }

  Future<CenterSession> session({String? tenantId}) async {
    final result = await call('GET', '/session', tenantId: tenantId);
    if (tenantId != null &&
        result is Json &&
        result['authenticated'] == true &&
        result['activeTenantId'] != tenantId) {
      throw const AppFailure('invalid_response');
    }
    return _session(result);
  }

  CenterSession _session(Object? result) {
    final json = result as Json;
    _csrf = json['csrf'] as String?;
    final session = CenterSession.fromJson(json);
    if (!session.authenticated) {
      _cookie = null;
      _activeTenantId = null;
    } else {
      activeTenantId = session.activeTenantId;
    }
    return session;
  }

  Future<void> logout() async {
    try {
      await call('POST', '/logout', includeTenant: false);
    } finally {
      _cookie = null;
      _csrf = null;
      _activeTenantId = null;
    }
  }

  Future<List<CenterTenantSummary>> listTenants() async {
    final result = await call('GET', '/tenants', includeTenant: false);
    final items = switch (result) {
      Json map when map['tenants'] is List => map['tenants'] as List,
      List list => list,
      _ => const <Object?>[],
    };
    return [
      for (final item in items)
        if (item is Json) CenterTenantSummary.fromJson(item),
    ];
  }

  Future<CenterTenantSummary> createTenant({
    required String slug,
    required String name,
    int maxNodes = 0,
    double maxRelayMbps = 0,
  }) async {
    final result = await call(
      'POST',
      '/tenants',
      includeTenant: false,
      body: {
        'slug': slug.trim(),
        'name': name.trim(),
        if (maxNodes > 0) 'maxNodes': maxNodes,
        if (maxRelayMbps > 0) 'maxRelayMbps': maxRelayMbps,
      },
    ) as Json;
    final raw = result['tenant'] is Json ? result['tenant'] as Json : result;
    return CenterTenantSummary.fromJson(raw);
  }

  Future<CenterTenantSummary> updateTenant(
    String id, {
    String? name,
    String? status,
    int? maxNodes,
    double? maxRelayMbps,
  }) async {
    final result = await call(
      'PATCH',
      '/tenants/${Uri.encodeComponent(id)}',
      includeTenant: false,
      body: {
        if (name != null) 'name': name.trim(),
        if (status != null) 'status': status.trim(),
        'maxNodes': ?maxNodes,
        'maxRelayMbps': ?maxRelayMbps,
      },
    ) as Json;
    final raw = result['tenant'] is Json ? result['tenant'] as Json : result;
    return CenterTenantSummary.fromJson(raw);
  }

  Future<void> deleteTenant(String id) async {
    await call(
      'DELETE',
      '/tenants/${Uri.encodeComponent(id)}',
      includeTenant: false,
    );
    if (_activeTenantId == id) {
      _activeTenantId = null;
    }
  }

  void close() => _http.close(force: true);

  bool _shouldIncludeTenant(String path, bool? includeTenant) {
    if (includeTenant != null) return includeTenant;
    if (path == '/login' || path == '/logout') return false;
    if (path == '/tenants' || path.startsWith('/tenants/')) return false;
    return true;
  }

  Future<Object?> call(
    String method,
    String path, {
    Json? body,
    Map<String, String>? query,
    bool? includeTenant,
    String? tenantId,
  }) async {
    final targetTenant = tenantId ?? _activeTenantId;
    final target = origin.replace(
      path: '/admin/api$path',
      queryParameters: query,
    );
    final request = await _http.openUrl(method, target);
    request.followRedirects = false;
    request.headers.set(HttpHeaders.acceptHeader, 'application/json');
    request.headers.set(HttpHeaders.acceptLanguageHeader, language);
    if (_cookie case final cookie?) request.cookies.add(cookie);
    if (_csrf case final csrf?) request.headers.set('X-CSRF-Token', csrf);
    if (_shouldIncludeTenant(path, includeTenant)) {
      if (targetTenant != null && targetTenant.isNotEmpty) {
        request.headers.set(tenantHeader, targetTenant);
      }
    }
    if (body != null) {
      request.headers.contentType = ContentType.json;
      request.write(jsonEncode(body));
    }
    try {
      return await _readResponse(request, path).timeout(
        const Duration(seconds: 35),
        onTimeout: () {
          request.abort();
          throw const AppFailure('timeout');
        },
      );
    } on FormatException {
      throw const AppFailure('invalid_response');
    }
  }

  Future<Object?> _readResponse(HttpClientRequest request, String path) async {
    final response = await request.close();
    if (response.isRedirect) {
      await response.drain<void>();
      throw const AppFailure('redirect');
    }
    if (response.statusCode == HttpStatus.unauthorized) {
      _cookie = null;
      _csrf = null;
      _activeTenantId = null;
      if (path != '/login') onSessionExpired?.call();
    }
    final buffer = BytesBuilder(copy: false);
    await for (final chunk in response) {
      if (buffer.length + chunk.length > 16 * 1024 * 1024) {
        throw const AppFailure('invalid_response');
      }
      buffer.add(chunk);
    }
    final text = utf8.decode(buffer.takeBytes());
    final value = text.isEmpty ? null : jsonDecode(text);
    if (response.statusCode < 200 || response.statusCode >= 300) {
      final error = value is Json ? value['error'] : null;
      final code = error is Json ? error['code'] as String? : null;
      final detail = error is Json ? error['message'] as String? : null;
      throw AppFailure(code ?? 'http_error', detail);
    }
    if (path == '/login' && value is Json && value['authenticated'] == true) {
      for (final cookie in response.cookies) {
        final secure =
            cookie.name == '__Host-acktier-admin' &&
            cookie.path == '/' &&
            cookie.secure &&
            origin.scheme == 'https';
        final loopback =
            cookie.name == 'acktier_admin' &&
            cookie.path == '/admin/' &&
            origin.scheme == 'http';
        if (secure || loopback) {
          _cookie = cookie;
        }
      }
      if (_cookie == null) throw const AppFailure('invalid_response');
    }
    return value;
  }
}
