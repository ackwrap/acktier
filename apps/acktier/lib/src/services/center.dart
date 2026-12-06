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

class CenterSession {
  const CenterSession(this.authenticated, this.mode, {this.nodeControlUrl});

  factory CenterSession.fromJson(Json json) =>
      CenterSession(json['authenticated'] == true, switch (json['ownerMode']) {
        'unbound' => SigningMode.unbound,
        'trusted-node-waiting' => SigningMode.waiting,
        'managed' => SigningMode.managed,
        'trusted-node' => SigningMode.observer,
        _ => SigningMode.unknown,
      }, nodeControlUrl: json['nodeControlUrl'] as String?);

  final bool authenticated;
  final SigningMode mode;
  final String? nodeControlUrl;
  bool get managed => mode == SigningMode.managed;
  bool get needsSetup =>
      mode == SigningMode.unbound || mode == SigningMode.waiting;
}

class CenterClient {
  CenterClient(this.origin, {required this.language, this.onSessionExpired}) {
    _http.findProxy = (_) => 'DIRECT';
    _http.connectionTimeout = const Duration(seconds: 10);
  }

  final Uri origin;
  String language;
  final void Function()? onSessionExpired;
  final _http = HttpClient();
  Cookie? _cookie;
  String? _csrf;

  Future<CenterSession> login(String password) async {
    return _session(await call('POST', '/login', body: {'password': password}));
  }

  Future<CenterSession> session() async =>
      _session(await call('GET', '/session'));

  CenterSession _session(Object? result) {
    final json = result as Json;
    _csrf = json['csrf'] as String?;
    final session = CenterSession.fromJson(json);
    if (!session.authenticated) _cookie = null;
    return session;
  }

  Future<void> logout() async {
    await call('POST', '/logout');
  }

  void close() => _http.close(force: true);

  Future<Object?> call(
    String method,
    String path, {
    Json? body,
    Map<String, String>? query,
  }) async {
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
