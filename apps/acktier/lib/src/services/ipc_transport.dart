import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'ipc_http_wire.dart';
import 'ipc_windows_pipe.dart';

const String defaultWindowsPipeEndpoint = r'pipe://\\.\pipe\acktier-daemon';
const String defaultLinuxSocketEndpoint = 'unix:///run/acktier/acktierd.sock';
const String defaultMacOsSocketEndpoint =
    'unix:///var/run/acktier/acktierd.sock';

enum LocalEndpointKind { pipe, unix, http }

class ParsedLocalEndpoint {
  const ParsedLocalEndpoint(this.kind, this.target, this.displayUri);
  final LocalEndpointKind kind;
  final String target;
  final String displayUri;

  bool get isKernelIpc =>
      kind == LocalEndpointKind.pipe || kind == LocalEndpointKind.unix;
}

/// Parses an endpoint string into a Windows Named Pipe, Unix Domain Socket, or HTTP loopback URL.
ParsedLocalEndpoint parseLocalEndpoint(String raw) {
  final s = raw.trim();
  final lower = s.toLowerCase();
  if (lower.startsWith('pipe://')) {
    var p = s.substring('pipe://'.length).trim();
    if (p.isEmpty) p = r'\\.\pipe\acktier-daemon';
    if (!p.startsWith(r'\\.\pipe\')) {
      p = r'\\.\pipe\' + p.replaceFirst(RegExp(r'^[\\/]+'), '');
    }
    return ParsedLocalEndpoint(LocalEndpointKind.pipe, p, 'pipe://$p');
  }
  if (s.startsWith(r'\\.\pipe\')) {
    return ParsedLocalEndpoint(LocalEndpointKind.pipe, s, 'pipe://$s');
  }
  if (lower.startsWith('unix://')) {
    final p = s.substring('unix://'.length).trim();
    return ParsedLocalEndpoint(LocalEndpointKind.unix, p, 'unix://$p');
  }
  if (s.startsWith('/') && lower.endsWith('.sock')) {
    return ParsedLocalEndpoint(LocalEndpointKind.unix, s, 'unix://$s');
  }
  final normalized = s.contains('://') ? s : 'http://$s';
  final clean = normalized.replaceAll(RegExp(r'/+$'), '');
  return ParsedLocalEndpoint(LocalEndpointKind.http, clean, clean);
}

/// Returns the ordered list of kernel IPC endpoints for the current desktop OS.
List<ParsedLocalEndpoint> defaultDesktopIpcCandidates() {
  if (Platform.isWindows) {
    return [parseLocalEndpoint(defaultWindowsPipeEndpoint)];
  }
  if (Platform.isMacOS) {
    return [parseLocalEndpoint(defaultMacOsSocketEndpoint)];
  }
  if (Platform.isLinux) {
    final xdg = Platform.environment['XDG_RUNTIME_DIR']?.trim() ?? '';
    return [
      parseLocalEndpoint(defaultLinuxSocketEndpoint),
      if (xdg.isNotEmpty)
        parseLocalEndpoint('unix://$xdg/acktier/acktierd.sock'),
    ];
  }
  return const [];
}

/// Sends a single HTTP/1.1 request over either a Windows Named Pipe or Unix Domain Socket.
Future<IpcHttpResponse> sendKernelIpcRequest({
  required ParsedLocalEndpoint endpoint,
  required String method,
  required String pathAndQuery,
  Map<String, String>? headers,
  List<int>? bodyBytes,
  String? daemonExecutable,
  int? servicePid,
  Duration timeout = const Duration(seconds: 15),
}) async {
  final reqBytes = encodeIpcHttpRequest(
    method: method,
    pathAndQuery: pathAndQuery,
    headers: headers,
    bodyBytes: bodyBytes,
    keepAlive: false,
  );

  if (endpoint.kind == LocalEndpointKind.pipe) {
    return sendWindowsPipeRequest(
      pipePath: endpoint.target,
      requestBytes: reqBytes,
      daemonExecutable: daemonExecutable,
      servicePid: servicePid,
      timeout: timeout,
    );
  }

  final addr = InternetAddress(endpoint.target, type: InternetAddressType.unix);
  final socket = await Socket.connect(addr, 0, timeout: timeout);
  try {
    socket.add(reqBytes);
    await socket.flush();
    final out = BytesBuilder(copy: false);
    await for (final chunk in socket.timeout(timeout)) {
      if (out.length + chunk.length > 8 * 1024 * 1024) {
        throw const SocketException('IPC response exceeded 8 MiB limit');
      }
      out.add(chunk);
    }
    return decodeIpcHttpResponse(out.takeBytes());
  } finally {
    socket.destroy();
  }
}

/// Subscribes to `GET /local/v1/watch` over a Windows Named Pipe or Unix Domain Socket.
Stream<String> watchKernelIpcNdjson(
  ParsedLocalEndpoint endpoint, {
  String? daemonExecutable,
  int? servicePid,
}) {
  final reqBytes = encodeIpcHttpRequest(
    method: 'GET',
    pathAndQuery: '/local/v1/watch',
    headers: const {'Accept': 'application/x-ndjson'},
    keepAlive: true,
  );

  if (endpoint.kind == LocalEndpointKind.pipe) {
    return watchWindowsPipeNdjson(
      pipePath: endpoint.target,
      requestBytes: reqBytes,
      daemonExecutable: daemonExecutable,
      servicePid: servicePid,
    );
  }

  late final StreamController<String> controller;
  Socket? socket;
  final decoder = IpcHttpNdjsonStreamDecoder();
  StreamSubscription<Uint8List>? sockSub;
  StreamSubscription<String>? lineSub;

  Future<void> cleanup() async {
    await sockSub?.cancel();
    sockSub = null;
    await lineSub?.cancel();
    lineSub = null;
    decoder.close();
    socket?.destroy();
    socket = null;
  }

  controller = StreamController<String>(
    onListen: () async {
      lineSub = decoder.lines.listen(
        (line) {
          if (!controller.isClosed) controller.add(line);
        },
        onError: (Object err, StackTrace st) {
          if (!controller.isClosed) controller.addError(err, st);
          unawaited(cleanup().then((_) => controller.close()));
        },
        onDone: () {
          if (!controller.isClosed) unawaited(controller.close());
        },
      );

      try {
        final addr = InternetAddress(
          endpoint.target,
          type: InternetAddressType.unix,
        );
        final s = await Socket.connect(
          addr,
          0,
          timeout: const Duration(seconds: 4),
        );
        socket = s;
        s.add(reqBytes);
        await s.flush();
        sockSub = s.listen(
          decoder.addChunk,
          onError: (Object err, StackTrace st) {
            if (!controller.isClosed) controller.addError(err, st);
            unawaited(cleanup().then((_) => controller.close()));
          },
          onDone: () {
            decoder.close();
            unawaited(cleanup().then((_) => controller.close()));
          },
        );
      } catch (e, st) {
        if (!controller.isClosed) controller.addError(e, st);
        await cleanup();
        if (!controller.isClosed) await controller.close();
      }
    },
    onCancel: cleanup,
  );

  return controller.stream;
}
