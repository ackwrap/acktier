import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'center.dart';

bool get supportsLocalDaemon =>
    Platform.isWindows || Platform.isMacOS || Platform.isLinux;

class DesktopDaemon {
  const DesktopDaemon(this.executable);

  final String executable;

  Future<Json> status() async =>
      jsonDecode(await run(['status', '--json'])) as Json;

  Future<String> run(
    List<String> args, {
    String? input,
    Duration timeout = const Duration(seconds: 40),
  }) async {
    final process = await Process.start(executable, args, runInShell: false);
    final result = Future.wait<Object?>([
      process.exitCode,
      utf8.decoder.bind(process.stdout).join(),
      utf8.decoder.bind(process.stderr).join(),
      _sendInput(process, input),
    ]);
    try {
      final values = await result.timeout(timeout);
      final code = values[0] as int;
      final output = values[1] as String;
      final error = values[2] as String;
      if (code != 0) {
        throw AppFailure(
          'daemon_failed',
          error.trim().isEmpty ? null : error.trim(),
        );
      }
      return output;
    } on TimeoutException {
      process.kill();
      throw const AppFailure('timeout');
    }
  }

  Future<void> _sendInput(Process process, String? input) async {
    try {
      if (input != null) process.stdin.add(utf8.encode('$input\n'));
      await process.stdin.close();
    } on IOException {
      // A child that rejects the command can exit before consuming stdin.
    }
  }
}

class TrustedNode {
  const TrustedNode(this.daemon, this.center, this.directory);

  final DesktopDaemon daemon;
  final Uri center;
  final String directory;

  Future<String> command(
    String name, {
    List<String> flags = const [],
    String? input,
  }) => daemon.run([
    'trusted-node',
    name,
    '--server',
    center.toString(),
    '--dir',
    directory,
    ...flags,
  ], input: input);

  Future<void> pair(String code) async {
    await command('pair', input: code);
  }

  Future<List<Json>> list(String name) async =>
      rows(jsonDecode(await command(name)));

  Future<Json> createKey(String label, int hours, bool reusable) async =>
      jsonDecode(
        await command(
          'key-create',
          flags: [
            '--label=$label',
            '--ttl-hours=$hours',
            '--reusable=$reusable',
          ],
        ),
      ) as Json;

  Future<void> revokeKey(String id) async {
    await command('key-revoke', flags: ['--id=$id']);
  }

  Future<Json> prepareMember(Json draft, String nodeKey, String name) async =>
      jsonDecode(
        await command(
          'prepare-member',
          input: jsonEncode({'draft': draft, 'nodeKey': nodeKey, 'name': name}),
        ),
      ) as Json;

  Future<String> apply(String source, {int? expectedVersion}) => command(
    'apply',
    flags: [
      '--policy=-',
      if (expectedVersion != null && expectedVersion > 0)
        '--if-version=$expectedVersion',
    ],
    input: source,
  );
}
