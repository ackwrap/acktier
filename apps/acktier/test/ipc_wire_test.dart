import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:acktier_app/src/services/center.dart';
import 'package:acktier_app/src/services/ipc_http_wire.dart';
import 'package:acktier_app/src/services/ipc_transport.dart';
import 'package:acktier_app/src/services/local_node.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  final installedDaemon = Platform.environment['ACKTIER_TEST_INSTALLED_DAEMON'];
  test(
    'installed desktop connects to the OS service over kernel IPC',
    () async {
      final executable = installedDaemon!;
      final service = await readDaemonServiceStatus(executable);
      expect(service?['running'], isTrue, reason: '$service');
      final client = LocalNodeClient(
        baseUrl: 'auto',
        daemonExecutable: executable,
      );
      addTearDown(client.close);

      final status = await client.status().timeout(const Duration(seconds: 15));
      expect(
        status['state'],
        'Stopped',
        reason: 'installation must not enroll the node',
      );
      expect(client.isKernelIpc, isTrue);
      expect(client.activeEndpoint, service!['ipcAddr']);
      final instance = await client.daemonInstance();
      expect(instance?.systemService, isTrue);
      expect(instance?.pid, service['pid']);
      final snapshot = await client.watch().first.timeout(
        const Duration(seconds: 15),
      );
      expect(snapshot['type'], 'snapshot');
    },
    skip: installedDaemon == null,
  );

  test('parseLocalEndpoint classifies Named Pipe, Unix socket, and HTTP', () {
    final win1 = parseLocalEndpoint(r'pipe://\\.\pipe\acktier-daemon');
    expect(win1.kind, LocalEndpointKind.pipe);
    expect(win1.target, r'\\.\pipe\acktier-daemon');
    expect(win1.isKernelIpc, isTrue);

    final win2 = parseLocalEndpoint(r'\\.\pipe\custom-acktier');
    expect(win2.kind, LocalEndpointKind.pipe);
    expect(win2.displayUri, r'pipe://\\.\pipe\custom-acktier');

    final unix1 = parseLocalEndpoint('unix:///run/acktier/acktierd.sock');
    expect(unix1.kind, LocalEndpointKind.unix);
    expect(unix1.target, '/run/acktier/acktierd.sock');
    expect(unix1.isKernelIpc, isTrue);

    final http1 = parseLocalEndpoint('127.0.0.1:41920');
    expect(http1.kind, LocalEndpointKind.http);
    expect(http1.displayUri, 'http://127.0.0.1:41920');
    expect(http1.isKernelIpc, isFalse);
  });

  test(
    'IpcHttpNdjsonStreamDecoder handles split chunked UTF-8 NDJSON frames',
    () async {
      final decoder = IpcHttpNdjsonStreamDecoder();
      final collected = <String>[];
      final sub = decoder.lines.listen(collected.add);

      final line1 = '{"type":"snapshot","self":"香港边缘节点"}\n';
      final line2 = '{"type":"log","msg":"隧道握手成功"}\n';
      final b1 = utf8.encode(line1);
      final b2 = utf8.encode(line2);

      final wire = BytesBuilder()
        ..add(
          ascii.encode(
            'HTTP/1.1 200 OK\r\n'
            'Content-Type: application/x-ndjson\r\n'
            'Transfer-Encoding: chunked\r\n\r\n',
          ),
        )
        ..add(ascii.encode('${b1.length.toRadixString(16)}\r\n'))
        ..add(b1)
        ..add(ascii.encode('\r\n${b2.length.toRadixString(16)}\r\n'))
        ..add(b2)
        ..add(ascii.encode('\r\n0\r\n\r\n'));

      final fullBytes = wire.takeBytes();
      // Feed 7 bytes at a time so multi-byte Chinese UTF-8 codepoints and CRLF boundaries split mid-frame.
      for (var i = 0; i < fullBytes.length; i += 7) {
        final end = (i + 7 < fullBytes.length) ? i + 7 : fullBytes.length;
        decoder.addChunk(fullBytes.sublist(i, end));
      }
      await Future<void>.delayed(Duration.zero);
      await sub.cancel();

      expect(collected.length, 2);
      expect(jsonDecode(collected[0])['self'], '香港边缘节点');
      expect(jsonDecode(collected[1])['msg'], '隧道握手成功');
    },
  );

  test('Windows LocalAPI rejects a pipe owned by another program', () async {
    final pipeName =
        'acktier-dart-unverified-${DateTime.now().microsecondsSinceEpoch}';
    final server = await Process.start('powershell.exe', [
      '-NoProfile',
      '-NonInteractive',
      '-Command',
      '''
        \$ErrorActionPreference = 'Stop'
        \$pipe = [IO.Pipes.NamedPipeServerStream]::new('$pipeName', [IO.Pipes.PipeDirection]::InOut)
        try {
          for (\$i = 0; \$i -lt 2; \$i++) {
            [Console]::WriteLine('ready')
            \$pipe.WaitForConnection()
            try {
              if (\$pipe.ReadByte() -ge 0) {
                \$body = '{"state":"Running"}'
                \$wire = "HTTP/1.1 200 OK`r`nContent-Length: \$(\$body.Length)`r`n`r`n\$body"
                \$bytes = [Text.Encoding]::UTF8.GetBytes(\$wire)
                \$pipe.Write(\$bytes, 0, \$bytes.Length)
              }
            } catch [IO.IOException] {}
            \$pipe.Disconnect()
          }
        } finally { \$pipe.Dispose() }
        ''',
    ]);
    final stdout = StreamIterator(
      server.stdout.transform(utf8.decoder).transform(const LineSplitter()),
    );
    addTearDown(() async {
      server.kill();
      await server.exitCode;
      await stdout.cancel();
    });
    final client = LocalNodeClient(baseUrl: 'pipe://$pipeName');
    addTearDown(client.close);
    final unverified = isA<AppFailure>().having(
      (error) => error.code,
      'code',
      'daemon_ipc_unverified',
    );

    expect(await stdout.moveNext().timeout(const Duration(seconds: 5)), isTrue);
    expect(stdout.current, 'ready');
    await expectLater(
      client.status().timeout(const Duration(seconds: 5)),
      throwsA(unverified),
    );

    expect(await stdout.moveNext().timeout(const Duration(seconds: 5)), isTrue);
    expect(stdout.current, 'ready');
    await expectLater(
      client.watch().first.timeout(const Duration(seconds: 5)),
      throwsA(unverified),
    );
  }, skip: !Platform.isWindows);

  test('Dart LocalNodeClient connects to Go acktierd over zero-port Kernel IPC', () async {
    final exe = defaultDaemonExecutable();
    if (!File(exe).existsSync()) {
      return;
    }

    final tmpDir = await Directory.systemTemp.createTemp('acktier-dart-ipc-');
    addTearDown(() async {
      if (tmpDir.existsSync()) {
        await tmpDir.delete(recursive: true);
      }
    });

    final ts = DateTime.now().microsecondsSinceEpoch;
    final ipcUri = Platform.isWindows
        ? 'pipe://\\\\.\\pipe\\acktier-dart-e2e-$ts'
        : 'unix://${tmpDir.path}/acktierd.sock';
    final statePath = '${tmpDir.path}${Platform.pathSeparator}state.json';

    final proc = await Process.start(exe, [
      'daemon',
      '-tun',
      'memory',
      '-upnp=false',
      '-lan-discovery=false',
      '-udp=',
      '-tcp=',
      '-hy2=',
      '-anytls=',
      '-api=',
      '-ipc',
      ipcUri,
      '-state',
      statePath,
    ]);
    final stderrBuf = StringBuffer();
    proc.stderr.transform(utf8.decoder).listen(stderrBuf.write);
    proc.stdout.transform(utf8.decoder).listen(stderrBuf.write);
    addTearDown(() async {
      proc.kill();
      await proc.exitCode;
    });

    final client = LocalNodeClient(baseUrl: ipcUri);
    addTearDown(client.close);

    Map<String, dynamic>? status;
    Object? lastErr;
    for (var attempt = 0; attempt < 15; attempt++) {
      await Future<void>.delayed(const Duration(milliseconds: 150));
      try {
        status = await client.status().timeout(const Duration(seconds: 6));
        break;
      } catch (e) {
        lastErr = e;
      }
    }

    expect(
      status,
      isNotNull,
      reason:
          'Failed to reach acktierd over $ipcUri (err=$lastErr, daemon=${stderrBuf.toString()})',
    );
    expect('${status!['selfNodeKey'] ?? ''}', isNotEmpty);
    expect(status['state'], 'Stopped');
    expect(status['serverUrl'], anyOf(isNull, isEmpty));
    expect(status['peers'], anyOf(isNull, isEmpty));

    final firstWatchEvent = await client.watch().first.timeout(
      const Duration(seconds: 6),
    );
    expect(firstWatchEvent['type'], 'snapshot');
    expect(firstWatchEvent['status'], isA<Map<String, dynamic>>());

    // Verify RequireOwner still fails closed on Up when no reachable center provides verified owner trust.
    await expectLater(
      client
          .up({'serverUrl': 'http://127.0.0.1:9'})
          .timeout(const Duration(seconds: 6)),
      throwsA(
        predicate<Object>((e) => '$e'.contains('request center owner trust')),
      ),
    );
    final afterFailedUp = await client.status().timeout(
      const Duration(seconds: 6),
    );
    expect(afterFailedUp['state'], 'Stopped');
    expect(afterFailedUp['networkAuthorized'], isNot(true));
  });
}
