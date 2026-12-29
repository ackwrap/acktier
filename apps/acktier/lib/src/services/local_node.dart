import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'center.dart';
import 'ipc_http_wire.dart';
import 'ipc_transport.dart';
import 'ipc_windows_pipe.dart' show UnverifiedPipeServer;
import 'node_backend.dart';
import 'transport_listeners.dart';

const String defaultLocalApiUrl = 'http://127.0.0.1:41920';

typedef DaemonInstance = ({String id, int pid, bool systemService});
typedef _ServiceIPC = ({ParsedLocalEndpoint endpoint, int? pid});

bool hasCenterAuthorization(Json? status) =>
    status?['state'] == 'Running' && status?['networkAuthorized'] == true;

bool hasSystemTun(Json? status) => status?['systemTUN'] == true;

bool isSelfExitNodeStatus(Json? status) => status?['selfIsExitNode'] == true;

Json? decentralizedInfo(Json? status) {
  final direct = status?['decentralized'];
  if (direct is Json) return direct;
  final nested = status?['nodeStatus'];
  if (nested is Json && nested['decentralized'] is Json) {
    return nested['decentralized'] as Json;
  }
  return null;
}

Json? exitUpstreamInfo(Json? status) {
  final direct = status?['exitUpstream'];
  if (direct is Json) return direct;
  final nested = status?['nodeStatus'];
  if (nested is Json && nested['exitUpstream'] is Json) {
    return nested['exitUpstream'] as Json;
  }
  return null;
}

bool isDecentralizedStatus(Json? status) {
  if (status == null) return false;
  if (status['networkMode'] == 'decentralized') return true;
  final nested = status['nodeStatus'];
  if (nested is Json && nested['networkMode'] == 'decentralized') return true;
  return decentralizedInfo(status)?['enabled'] == true;
}

/// Resolves the OS-user-owned LocalAPI bearer token file path,
/// matching `internal/daemon/localapi.TokenFilePathForAddr`.
String localApiTokenPath(String addrOrUrl) {
  var raw = addrOrUrl.trim();
  if (raw.isEmpty) raw = defaultLocalApiUrl;
  if (raw.contains('://')) {
    final uri = Uri.tryParse(raw);
    if (uri != null && uri.host.isNotEmpty) {
      final port = uri.hasPort ? uri.port : 41920;
      raw = '${uri.host}:$port';
    }
  }
  var host = '127.0.0.1';
  var port = '41920';
  final lastColon = raw.lastIndexOf(':');
  if (lastColon > 0 && !raw.endsWith(']')) {
    host = raw.substring(0, lastColon);
    port = raw.substring(lastColon + 1);
  }
  if (host.isEmpty || host.toLowerCase() == 'localhost') {
    host = '127.0.0.1';
  }
  final safeHost = host
      .replaceAll(':', '_')
      .replaceAll('.', '_')
      .replaceAll('[', '')
      .replaceAll(']', '');
  final baseDir = _userConfigDir();
  final sep = Platform.pathSeparator;
  return '$baseDir${sep}acktier${sep}localapi-$safeHost-$port.token';
}

String _userConfigDir() {
  final env = Platform.environment;
  if (Platform.isWindows) {
    final appData = env['APPDATA'];
    if (appData != null && appData.trim().isNotEmpty) return appData.trim();
  } else if (Platform.isMacOS) {
    final home = env['HOME'];
    if (home != null && home.trim().isNotEmpty) {
      return '${home.trim()}/Library/Application Support';
    }
  } else {
    final xdg = env['XDG_CONFIG_HOME'];
    if (xdg != null && xdg.trim().isNotEmpty) return xdg.trim();
    final home = env['HOME'];
    if (home != null && home.trim().isNotEmpty) return '${home.trim()}/.config';
  }
  return Directory.systemTemp.path;
}

String readLocalApiToken(String apiUrl) {
  final envTok = Platform.environment['ACKTIER_LOCAL_TOKEN']?.trim() ?? '';
  if (envTok.isNotEmpty) return envTok;
  try {
    final file = File(localApiTokenPath(apiUrl));
    if (!file.existsSync()) return '';
    return file.readAsStringSync().trim();
  } on IOException {
    return '';
  }
}

class LocalNodeClient extends LocalNodeBackend {
  LocalNodeClient({String? baseUrl, String? token, String? daemonExecutable})
    : _configuredRaw = (baseUrl ?? Platform.environment['ACKTIER_API'] ?? '')
          .trim(),
      _explicitToken = token?.trim() ?? '',
      _daemonExecutable = daemonExecutable?.trim() {
    _autoMode =
        _configuredRaw.isEmpty || _configuredRaw.toLowerCase() == 'auto';
    if (_autoMode) {
      final candidates = defaultDesktopIpcCandidates();
      _resolvedEndpoint = candidates.isNotEmpty
          ? candidates.first
          : parseLocalEndpoint(defaultLocalApiUrl);
    } else {
      _resolvedEndpoint = parseLocalEndpoint(_configuredRaw);
    }
    _http.findProxy = (_) => 'DIRECT';
    _http.connectionTimeout = const Duration(seconds: 4);
  }

  final String _configuredRaw;
  final String _explicitToken;
  final String? _daemonExecutable;
  late final bool _autoMode;
  late ParsedLocalEndpoint _resolvedEndpoint;
  final _http = HttpClient();
  Future<_ServiceIPC?>? _serviceEndpoint;
  DateTime? _serviceEndpointCheckedAt;
  int? _resolvedServicePid;

  Future<_ServiceIPC?> _installedServiceEndpoint() {
    final executable = _daemonExecutable;
    if (!(Platform.isWindows || Platform.isMacOS) ||
        executable == null ||
        executable.isEmpty) {
      return Future.value();
    }
    final now = DateTime.now();
    final checkedAt = _serviceEndpointCheckedAt;
    if (checkedAt == null ||
        now.difference(checkedAt) >= const Duration(seconds: 5)) {
      _serviceEndpointCheckedAt = now;
      _serviceEndpoint = readDaemonServiceStatus(executable).then((status) {
        final address = status?['ipcAddr'];
        final pid = status?['pid'];
        if (status?['installed'] != true) return null;
        final running = status?['running'] == true;
        if (address is! String || (running && (pid is! int || pid <= 0))) {
          throw const AppFailure('invalid_response');
        }
        final endpoint = parseLocalEndpoint(address);
        final expected = Platform.isWindows
            ? LocalEndpointKind.pipe
            : LocalEndpointKind.unix;
        if (endpoint.kind != expected || endpoint.target.isEmpty) {
          throw const AppFailure('invalid_response');
        }
        return (endpoint: endpoint, pid: running ? pid as int : null);
      });
    }
    return _serviceEndpoint!;
  }

  /// Configured endpoint input (`auto` defaults to the platform Kernel IPC URI).
  String get baseUrl => _resolvedEndpoint.displayUri;

  /// Active resolved endpoint URI (`pipe://...`, `unix://...`, or `http://127.0.0.1:41920`).
  String get activeEndpoint => _resolvedEndpoint.displayUri;

  /// Whether the active endpoint uses an OS-kernel IPC channel (Named Pipe or Unix Domain Socket).
  bool get isKernelIpc => _resolvedEndpoint.isKernelIpc;

  /// Whether automatic Kernel IPC -> HTTP fallback discovery is active.
  bool get isAutoMode => _autoMode;

  bool get targetsLocalDaemon {
    if (isKernelIpc) return true;
    final host = Uri.tryParse(_resolvedEndpoint.target)?.host ?? '';
    return host.toLowerCase() == 'localhost' ||
        InternetAddress.tryParse(host)?.isLoopback == true;
  }

  void close() => _http.close(force: true);

  @override
  Future<Json> status() async => await _call('GET', '/local/v1/status') as Json;

  Future<TransportListeners> loadTransportListeners() async =>
      TransportListeners.fromJson(
        await _call('GET', '/local/v1/transport-listeners') as Json,
      );

  Future<void> saveTransportListeners(TransportListeners values) async {
    await _call(
      'PUT',
      '/local/v1/transport-listeners',
      query: const {'apply': '1'},
      body: values.toJson(),
    );
  }

  @override
  Future<void> updateRuntimeConfig(Json body) async {
    await _call('PUT', '/local/v1/runtime-config', body: body);
  }

  @override
  Future<Json> mesh() async => await _call('GET', '/local/v1/mesh') as Json;

  @override
  Future<Json> netCheck() async =>
      await _call('GET', '/local/v1/netcheck') as Json;

  @override
  Future<List<Json>> logs() async {
    final res = await _call('GET', '/local/v1/logs');
    if (res is Json && res['logs'] is List) {
      return (res['logs'] as List).whereType<Json>().toList(growable: false);
    }
    return const [];
  }

  @override
  Future<Json> lookupDns(String name) async =>
      await _call('GET', '/local/v1/dns', query: {'name': name.trim()}) as Json;

  @override
  Future<Json> up(Json body) async =>
      await _call('POST', '/local/v1/up', body: body) as Json;

  @override
  Future<void> down() async {
    await _call('POST', '/local/v1/down', body: const {});
  }

  Future<void> shutdown() => _requestDaemonAction('shutdown');

  Future<void> restart() => _requestDaemonAction('restart');

  Future<void> _requestDaemonAction(String action) async {
    try {
      await _callLocalDaemon('POST', '/local/v1/$action');
    } on AppFailure catch (error) {
      if (error.code == 'local_not_found') {
        throw AppFailure('daemon_${action}_unsupported');
      }
      rethrow;
    }
  }

  Future<DaemonInstance?> daemonInstance() async {
    try {
      final data = await _callLocalDaemon('GET', '/local/v1/daemon');
      if (data
          case {
            'instanceId': final String id,
            'pid': final int pid,
            'systemService': final bool systemService,
          }
          when id.isNotEmpty && pid > 0) {
        return (id: id, pid: pid, systemService: systemService);
      }
      throw const AppFailure('invalid_response');
    } on AppFailure catch (error) {
      if (error.code == 'local_not_found') return null;
      rethrow;
    }
  }

  Future<Object?> _callLocalDaemon(String method, String path) async {
    if (!targetsLocalDaemon) throw const AppFailure('daemon_local_only');
    // Keep lifecycle operations on the endpoint that returned status.
    return _callEndpoint(
      _resolvedEndpoint,
      method,
      path,
      servicePid: _resolvedServicePid,
    );
  }

  @override
  Future<void> setExitNode(
    String? exitNode, {
    bool? allowLanAccess,
    bool? blockDirectBypass,
    bool? exitNoFallback,
    List<String>? exitBypass,
    List<String>? exitBypassDomains,
    List<String>? exitBypassDns,
  }) async {
    await _call(
      'POST',
      '/local/v1/exit-node',
      body: {
        'exitNode': ?exitNode,
        'allowLanAccess': ?allowLanAccess,
        'blockDirectBypass': ?blockDirectBypass,
        'exitNoFallback': ?exitNoFallback,
        'exitBypass': ?exitBypass,
        'exitBypassDomains': ?exitBypassDomains,
        'exitBypassDns': ?exitBypassDns,
      },
    );
  }

  @override
  Future<void> setExitProtection(
    String expectedExit, {
    required bool blockDirectBypass,
    required bool exitNoFallback,
  }) async {
    await _call('PATCH', '/local/v1/exit-node', body: {
      'exitNode': expectedExit,
      'blockDirectBypass': blockDirectBypass,
      'exitNoFallback': exitNoFallback,
    });
  }

  @override
  Future<Json> exitUpstreamStatus() async =>
      await _call('GET', '/local/v1/exit-upstream') as Json;

  @override
  Future<Json> internetExits(String target, {String? id, String? expected}) async =>
      await _call('POST', '/local/v1/exit-choices', body: {
        'target':target, 'id':?id, 'expected':?expected,
      }) as Json;

  @override
  Future<Json> exitPublication([Json? config]) async =>
      await _call(config == null ? 'GET' : 'PUT', '/local/v1/exit-publication', body:config) as Json;

  @override
  Future<Json> setExitUpstream(Json body) async =>
      await _call('PUT', '/local/v1/exit-upstream', body: body) as Json;

  @override
  Future<Json> rotateExitUpstream() async =>
      await _call('POST', '/local/v1/exit-upstream/rotate', body: const {})
          as Json;

  @override
  Future<void> setIcmpSimulation(Json config) async {
    await _call('PUT', '/local/v1/icmp-simulation', body: config);
  }

  @override
  Future<void> setPeerTransport(String peer, String protocol) async {
    await _call(
      'POST',
      '/local/v1/transport',
      body: {'peer': peer, 'peerTransport': protocol},
    );
  }

  @override
  Future<void> setPeerRelay(
    String peer,
    String relay, {
    List<Json>? hops,
  }) async {
    await _call(
      'POST',
      '/local/v1/peer-relay',
      body: {
        'peer': peer,
        'peerRelay': relay,
        if (hops != null && hops.isNotEmpty) 'hops': hops,
      },
    );
  }

  @override
  Future<Json> ping(String target, {int timeoutMs = 3000}) async => await _call(
    'POST',
    '/local/v1/ping',
    body: {'target': target.trim(), 'timeoutMs': timeoutMs},
  ) as Json;

  @override
  Future<void> notifyNetworkChange() async {
    await _call('POST', '/local/v1/network-change', body: const {});
  }

  @override
  Future<Json> p2pStatus() async =>
      await _call('GET', '/local/v1/p2p/status') as Json;

  @override
  Future<Json> p2pInit(Json body) async =>
      await _call('POST', '/local/v1/p2p/init', body: body) as Json;

  @override
  Future<Json> p2pInvite(Json body) async =>
      await _call('POST', '/local/v1/p2p/invite', body: body) as Json;

  @override
  Future<Json> p2pJoin(Json body) async =>
      await _call('POST', '/local/v1/p2p/join', body: body) as Json;

  @override
  Future<Json> p2pApprove(String nodeKey) async => await _call(
    'POST',
    '/local/v1/p2p/approve',
    body: {'nodeKey': nodeKey.trim()},
  ) as Json;

  @override
  Future<Json> p2pRevoke(String nodeKey) async => await _call(
    'POST',
    '/local/v1/p2p/revoke',
    body: {'nodeKey': nodeKey.trim()},
  ) as Json;

  @override
  Future<Json> p2pRecoveryExport(String passphrase) async => await _call(
    'POST',
    '/local/v1/p2p/recovery/export',
    body: {'passphrase': passphrase},
  ) as Json;

  @override
  Future<Json> p2pRecoveryImport(Json body) async =>
      await _call('POST', '/local/v1/p2p/recovery/import', body: body) as Json;

  /// Subscribes to `GET /local/v1/watch` real-time NDJSON push events over Kernel IPC or HTTP.
  @override
  Stream<Json> watch() async* {
    if (!_autoMode) {
      yield* _watchEndpoint(_resolvedEndpoint);
      return;
    }

    final service = await _installedServiceEndpoint();
    if (service != null) {
      if (service.pid == null) throw const AppFailure('daemon_unreachable');
      await for (final event in _watchEndpoint(
        service.endpoint,
        servicePid: service.pid,
      )) {
        _resolvedEndpoint = service.endpoint;
        _resolvedServicePid = service.pid;
        yield event;
      }
      return;
    }

    for (final ipc in defaultDesktopIpcCandidates()) {
      try {
        await for (final ev in _watchEndpoint(ipc)) {
          _resolvedEndpoint = ipc;
          _resolvedServicePid = null;
          yield ev;
        }
        return;
      } on AppFailure catch (e) {
        if (e.code != 'daemon_unreachable') rethrow;
      }
    }

    final fallbackHttp = parseLocalEndpoint(defaultLocalApiUrl);
    await for (final ev in _watchEndpoint(fallbackHttp)) {
      _resolvedEndpoint = fallbackHttp;
      _resolvedServicePid = null;
      yield ev;
    }
  }

  Stream<Json> _watchEndpoint(
    ParsedLocalEndpoint ep, {
    int? servicePid,
  }) async* {
    if (ep.isKernelIpc) {
      try {
        await for (final line in watchKernelIpcNdjson(
          ep,
          daemonExecutable: _daemonExecutable,
          servicePid: servicePid,
        )) {
          final decoded = jsonDecode(line);
          if (decoded is Json) yield decoded;
        }
      } on IpcHttpStatusException catch (e) {
        if (e.statusCode == HttpStatus.notFound) {
          throw const AppFailure('watch_unsupported', 'HTTP 404');
        }
        if (e.statusCode == HttpStatus.unauthorized) {
          throw AppFailure('local_unauthorized', e.body);
        }
        throw AppFailure('local_api_error', e.toString());
      } on UnverifiedPipeServer {
        _serviceEndpointCheckedAt = null;
        throw const AppFailure('daemon_ipc_unverified');
      } on SocketException catch (e) {
        if (servicePid != null) _serviceEndpointCheckedAt = null;
        throw AppFailure('daemon_unreachable', e.message);
      } on FormatException {
        throw const AppFailure('invalid_response');
      }
      return;
    }

    final origin = Uri.tryParse(ep.target);
    if (origin == null || !origin.hasAuthority) {
      throw const AppFailure('invalid_address');
    }
    final target = origin.replace(path: '/local/v1/watch');
    HttpClientRequest? request;
    try {
      request = await _http.openUrl('GET', target);
      request.followRedirects = false;
      request.headers.set(HttpHeaders.acceptHeader, 'application/x-ndjson');
      final token = _explicitToken.isNotEmpty
          ? _explicitToken
          : readLocalApiToken(ep.target);
      if (token.isNotEmpty) {
        request.headers.set(HttpHeaders.authorizationHeader, 'Bearer $token');
      }
      final response = await request.close().timeout(
        const Duration(seconds: 6),
        onTimeout: () {
          request?.abort();
          throw const AppFailure('timeout');
        },
      );
      if (response.statusCode == HttpStatus.notFound) {
        throw const AppFailure('watch_unsupported', 'HTTP 404');
      }
      if (response.statusCode == HttpStatus.unauthorized) {
        throw const AppFailure(
          'local_unauthorized',
          'Local daemon token mismatch or permission denied.',
        );
      }
      if (response.statusCode < 200 || response.statusCode >= 300) {
        throw AppFailure('local_api_error', 'HTTP ${response.statusCode}');
      }
      await for (final line
          in response.transform(utf8.decoder).transform(const LineSplitter())) {
        final trimmed = line.trim();
        if (trimmed.isEmpty) continue;
        final decoded = jsonDecode(trimmed);
        if (decoded is Json) yield decoded;
      }
    } on SocketException catch (e) {
      throw AppFailure('daemon_unreachable', e.message);
    } on HttpException catch (e) {
      throw AppFailure('daemon_unreachable', e.message);
    } on FormatException {
      throw const AppFailure('invalid_response');
    }
  }

  Future<Object?> _call(
    String method,
    String path, {
    Json? body,
    Map<String, String>? query,
  }) async {
    if (!_autoMode) {
      return _callEndpoint(
        _resolvedEndpoint,
        method,
        path,
        body: body,
        query: query,
      );
    }

    final service = await _installedServiceEndpoint();
    if (service != null) {
      if (service.pid == null) throw const AppFailure('daemon_unreachable');
      final result = await _callEndpoint(
        service.endpoint,
        method,
        path,
        body: body,
        query: query,
        servicePid: service.pid,
      );
      _resolvedEndpoint = service.endpoint;
      _resolvedServicePid = service.pid;
      return result;
    }

    Object? lastUnreachable;
    for (final ipc in defaultDesktopIpcCandidates()) {
      try {
        final res = await _callEndpoint(
          ipc,
          method,
          path,
          body: body,
          query: query,
        );
        _resolvedEndpoint = ipc;
        _resolvedServicePid = null;
        return res;
      } on AppFailure catch (e) {
        if (e.code != 'daemon_unreachable') rethrow;
        lastUnreachable = e;
      }
    }

    final fallbackHttp = parseLocalEndpoint(defaultLocalApiUrl);
    try {
      final res = await _callEndpoint(
        fallbackHttp,
        method,
        path,
        body: body,
        query: query,
      );
      _resolvedEndpoint = fallbackHttp;
      _resolvedServicePid = null;
      return res;
    } on AppFailure catch (e) {
      if (e.code == 'daemon_unreachable') {
        final candidates = defaultDesktopIpcCandidates();
        if (candidates.isNotEmpty) {
          _resolvedEndpoint = candidates.first;
          _resolvedServicePid = null;
        }
        throw lastUnreachable ?? e;
      }
      rethrow;
    }
  }

  Future<Object?> _callEndpoint(
    ParsedLocalEndpoint ep,
    String method,
    String path, {
    Json? body,
    Map<String, String>? query,
    int? servicePid,
  }) async {
    if (ep.isKernelIpc) {
      var pathAndQuery = path;
      if (query != null && query.isNotEmpty) {
        final qs = Uri(queryParameters: query).query;
        if (qs.isNotEmpty) pathAndQuery = '$path?$qs';
      }
      final headers = <String, String>{'Accept': 'application/json'};
      List<int>? bodyBytes;
      if (body != null) {
        headers['Content-Type'] = 'application/json';
        bodyBytes = utf8.encode(jsonEncode(body));
      }
      try {
        final resp = await sendKernelIpcRequest(
          endpoint: ep,
          method: method,
          pathAndQuery: pathAndQuery,
          headers: headers,
          bodyBytes: bodyBytes,
          daemonExecutable: _daemonExecutable,
          servicePid: servicePid,
        );
        return _decodeResponse(resp.statusCode, resp.bodyText.trim());
      } on UnverifiedPipeServer {
        _serviceEndpointCheckedAt = null;
        throw const AppFailure('daemon_ipc_unverified');
      } on SocketException catch (e) {
        if (servicePid != null) _serviceEndpointCheckedAt = null;
        throw AppFailure('daemon_unreachable', e.message);
      } on TimeoutException {
        throw const AppFailure('timeout');
      } on FormatException {
        throw const AppFailure('invalid_response');
      }
    }

    final origin = Uri.tryParse(ep.target);
    if (origin == null || !origin.hasAuthority) {
      throw const AppFailure('invalid_address');
    }
    final target = origin.replace(path: path, queryParameters: query);
    try {
      final request = await _http.openUrl(method, target);
      request.followRedirects = false;
      request.headers.set(HttpHeaders.acceptHeader, 'application/json');
      final token = _explicitToken.isNotEmpty
          ? _explicitToken
          : readLocalApiToken(ep.target);
      if (token.isNotEmpty) {
        request.headers.set(HttpHeaders.authorizationHeader, 'Bearer $token');
      }
      if (body != null) {
        request.headers.contentType = ContentType.json;
        request.write(jsonEncode(body));
      }
      final response = await request.close().timeout(
        const Duration(seconds: 15),
        onTimeout: () {
          request.abort();
          throw const AppFailure('timeout');
        },
      );
      final buffer = BytesBuilder(copy: false);
      await for (final chunk in response) {
        if (buffer.length + chunk.length > 8 * 1024 * 1024) {
          throw const AppFailure('invalid_response');
        }
        buffer.add(chunk);
      }
      return _decodeResponse(
        response.statusCode,
        utf8.decode(buffer.takeBytes()),
      );
    } on SocketException catch (e) {
      throw AppFailure('daemon_unreachable', e.message);
    } on HttpException catch (e) {
      throw AppFailure('daemon_unreachable', e.message);
    } on FormatException {
      throw const AppFailure('invalid_response');
    }
  }

  Object? _decodeResponse(int status, String text) {
    if (status == HttpStatus.unauthorized) {
      throw const AppFailure('local_unauthorized');
    }
    if (status == HttpStatus.notFound) {
      throw const AppFailure('local_not_found', 'HTTP 404');
    }
    if (status < 200 || status >= 300) {
      Object? decoded;
      try {
        decoded = jsonDecode(text);
      } on FormatException {
        // Some LocalAPI errors, including method and lifecycle errors, are plain text.
      }
      final detail = decoded is Json ? decoded['error'] as String? : null;
      throw AppFailure(
        status == HttpStatus.conflict ? 'local_conflict' : 'local_api_error',
        detail ?? 'HTTP $status',
      );
    }
    return text.isEmpty ? null : jsonDecode(text);
  }
}

Future<Json?> readDaemonServiceStatus(String executable) async {
  try {
    final result = await Process.run(executable.trim(), const [
      'service',
      'status',
      '--json',
    ], stdoutEncoding: utf8).timeout(const Duration(seconds: 4));
    if (result.exitCode != 0) return null;
    final decoded = jsonDecode('${result.stdout}');
    return decoded is Json ? decoded : null;
  } on Object {
    return null;
  }
}

/// Attempts to locate an installed `acktierd` binary near the app, in parent `bin/`, or on PATH.
String defaultDaemonExecutable() {
  final name = Platform.isWindows ? 'acktierd.exe' : 'acktierd';
  final sep = Platform.pathSeparator;
  final roots = <Directory>[
    File(Platform.resolvedExecutable).parent,
    Directory.current,
  ];
  for (final start in roots) {
    var dir = start;
    for (var depth = 0; depth < 8; depth++) {
      final direct = File('${dir.path}$sep$name');
      if (direct.existsSync()) return direct.path;
      final inBin = File('${dir.path}${sep}bin$sep$name');
      if (inBin.existsSync()) return inBin.path;
      final parent = dir.parent;
      if (parent.path == dir.path) break;
      dir = parent;
    }
  }
  return name;
}

String desktopDaemonStatePath() {
  final sep = Platform.pathSeparator;
  return '${_userConfigDir()}${sep}acktier${sep}acktierd-state.json';
}

String desktopTrustedSigningDirectory() {
  final sep = Platform.pathSeparator;
  return Directory('${_userConfigDir()}${sep}acktier${sep}trusted-node')
      .absolute
      .path;
}

/// Starts the enrolled desktop daemon using its existing profile.
Future<void> launchLocalDaemon(
  String executable, {
  String apiAddr = '127.0.0.1:41920',
  String ipcAddr = 'auto',
  String tunMode = 'auto',
}) async {
  try {
    await Process.start(
      executable.trim(),
      [
        'daemon',
        '-ipc',
        ipcAddr,
        '-api',
        apiAddr,
        '-state',
        desktopDaemonStatePath(),
        '-require-joined',
        '-tun',
        tunMode,
      ],
      environment: Platform.isLinux ? const {'ACKTIER_SYSTEM_SERVICE': '0'} : null,
      mode: ProcessStartMode.detached,
      runInShell: false,
    );
  } on ProcessException catch (e) {
    throw AppFailure('daemon_binary_missing', e.message);
  }
}

class TrustedNodeIdentity {
  const TrustedNodeIdentity({
    required this.directory,
    required this.version,
    this.networkId,
    this.publicKey,
    this.centerUrl,
    this.daemonExecutable,
    this.localEnrollmentFailure,
  });

  final String directory;
  final int version;
  final String? networkId;
  final String? publicKey;
  final String? centerUrl;
  final String? daemonExecutable;
  final Object? localEnrollmentFailure;

  String get policyPath => '$directory${Platform.pathSeparator}policy.json';

  TrustedNodeIdentity withConnection(Uri center, {String? executable}) =>
      TrustedNodeIdentity(
        directory: directory,
        version: version,
        networkId: networkId,
        publicKey: publicKey,
        centerUrl: center.toString(),
        daemonExecutable: executable,
        localEnrollmentFailure: localEnrollmentFailure,
      );

  bool usesCenter(String? address) {
    if (centerUrl == null || address == null) return false;
    try {
      return centerOrigin(address).toString() == centerUrl;
    } on AppFailure {
      return false;
    }
  }
}

/// Detects whether this desktop machine holds a paired trusted-node signing directory
/// (`signer.json`, `trust.json`, `policy.json`, and paired `authorization.json` or `lastVersion > 0`).
TrustedNodeIdentity? detectLocalTrustedNode({String? explicitDir}) {
  final sep = Platform.pathSeparator;
  final candidates = <String>[
    if (explicitDir != null && explicitDir.trim().isNotEmpty)
      explicitDir.trim(),
    if (Platform.environment['ACKTIER_TRUSTED_DIR'] case final String envDir
        when envDir.trim().isNotEmpty)
      envDir.trim(),
    desktopTrustedSigningDirectory(),
    '${Directory.current.path}${sep}data${sep}trusted-node',
  ];
  for (final rawDir in candidates) {
    final identity = inspectTrustedNodeDir(rawDir);
    if (identity != null) return identity;
  }
  return null;
}

TrustedNodeIdentity? inspectTrustedNodeDir(String rawDir) {
  if (rawDir.trim().isEmpty) return null;
  final dir = Directory(rawDir.trim()).absolute;
  if (!dir.existsSync()) return null;
  final sep = Platform.pathSeparator;
  final signerFile = File('${dir.path}$sep$signerJsonName');
  final trustFile = File('${dir.path}$sep$trustJsonName');
  final policyFile = File('${dir.path}$sep$policyJsonName');
  final authFile = File('${dir.path}$sep$authJsonName');
  if (!signerFile.existsSync() ||
      !trustFile.existsSync() ||
      !policyFile.existsSync()) {
    return null;
  }
  try {
    final signer = jsonDecode(signerFile.readAsStringSync());
    final trust = jsonDecode(trustFile.readAsStringSync());
    if (signer is! Map || trust is! Map || signer['pairingPending'] == true) {
      return null;
    }
    final version = (signer['lastVersion'] as num?)?.toInt() ?? 0;
    final paired = authFile.existsSync() || version > 0;
    if (!paired) return null;
    final publishedVersion = (trust['minimumVersion'] as num?)?.toInt();
    return TrustedNodeIdentity(
      directory: dir.path,
      version: publishedVersion ?? version,
      networkId: trust['networkId'] as String? ?? trust['networkID'] as String?,
      publicKey: trust['publicKey'] as String?,
    );
  } on Object {
    return null;
  }
}

const String signerJsonName = 'signer.json';
const String trustJsonName = 'trust.json';
const String policyJsonName = 'policy.json';
const String authJsonName = 'authorization.json';

Json? readTrustedPolicyFile(String directory) {
  final file = File('$directory${Platform.pathSeparator}policy.json');
  if (!file.existsSync()) return null;
  try {
    final decoded = jsonDecode(file.readAsStringSync());
    return decoded is Json ? decoded : null;
  } on Object {
    return null;
  }
}
