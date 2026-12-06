import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'center.dart';
import 'trusted_backend.dart';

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
    Map<String, String>? environment,
    Duration timeout = const Duration(seconds: 40),
  }) async {
    final process = await Process.start(
      executable,
      args,
      environment: environment,
      runInShell: false,
    );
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

class TrustedNode implements TrustedNodeValidityDriver {
  const TrustedNode(
    this.daemon,
    this.center,
    this.directory, {
    this.allowInsecureHttp = false,
    this.tlsCaPath = '',
  });

  final DesktopDaemon daemon;
  @override
  final Uri center;
  @override
  final String directory;
  final bool allowInsecureHttp;
  final String tlsCaPath;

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
    if (allowInsecureHttp) '--insecure-http',
    if (tlsCaPath.trim().isNotEmpty) '--tls-ca=${tlsCaPath.trim()}',
    ...flags,
  ], input: input);

  @override
  Future<void> pair(String code) async {
    await command('pair', input: code);
  }

  @override
  Future<List<Json>> list(String name) async =>
      rows(jsonDecode(await command(name)));

  @override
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

  @override
  Future<void> revokeKey(String id) async {
    await command('key-revoke', flags: ['--id=$id']);
  }

  @override
  Future<void> rejectRequest(String nodeKey) async {
    await command('request-reject', flags: ['--node-key=$nodeKey']);
  }

  @override
  Future<Json> prepareMember(Json draft, String nodeKey, String name) async =>
      jsonDecode(
        await command(
          'prepare-member',
          input: jsonEncode({'draft': draft, 'nodeKey': nodeKey, 'name': name}),
        ),
      ) as Json;

  @override
  Future<String> apply(
    String source, {
    int? expectedVersion,
    int? validForHours,
  }) => command(
    'apply',
    flags: [
      '--policy=-',
      if (expectedVersion != null && expectedVersion > 0)
        '--if-version=$expectedVersion',
      if (validForHours != null) '--valid-for=${validForHours}h',
    ],
    input: source,
  );

  @override
  Future<String> renew({int? validForHours}) => command(
    'renew',
    flags: [if (validForHours != null) '--valid-for=${validForHours}h'],
  );

  @override
  Future<TrustedSignerSnapshot?> inspect() async =>
      inspectTrustedFilesOnDisk(directory);
}

TrustedSignerSnapshot? inspectTrustedFilesOnDisk(String rawDir) {
  if (rawDir.trim().isEmpty) return null;
  final dir = Directory(rawDir.trim()).absolute;
  if (!dir.existsSync()) return null;
  final sep = Platform.pathSeparator;
  final trustFile = File('${dir.path}${sep}trust.json');
  final signerFile = File('${dir.path}${sep}signer.json');
  final policyFile = File('${dir.path}${sep}policy.json');
  final authFile = File('${dir.path}${sep}authorization.json');
  if (!trustFile.existsSync() || !signerFile.existsSync()) return null;
  try {
    final trustRaw = trustFile.readAsStringSync();
    final trust = jsonDecode(trustRaw);
    final signer = jsonDecode(signerFile.readAsStringSync());
    if (trust is! Json || signer is! Json || signer['pairingPending'] == true) {
      return null;
    }
    final lastVersion = (signer['lastVersion'] as num?)?.toInt() ?? 0;
    if (!authFile.existsSync() && lastVersion <= 0) return null;
    DateTime? expiresAt;
    if (authFile.existsSync()) {
      final auth = jsonDecode(authFile.readAsStringSync());
      if (auth is Json) {
        final payload = auth['payload'];
        if (payload is String && payload.isNotEmpty) {
          try {
            final snap = jsonDecode(
              utf8.decode(base64Url.decode(base64Url.normalize(payload))),
            );
            if (snap is Json && snap['expiresAt'] is String) {
              expiresAt = DateTime.tryParse(snap['expiresAt'] as String)
                  ?.toLocal();
            }
          } on Object {
            expiresAt = null;
          }
        }
      }
    }
    Json? policy;
    if (policyFile.existsSync()) {
      final decodedPol = jsonDecode(policyFile.readAsStringSync());
      if (decodedPol is Json) policy = decodedPol;
    }
    return TrustedSignerSnapshot(
      version: (trust['minimumVersion'] as num?)?.toInt() ?? lastVersion,
      networkId: trust['networkId'] as String? ?? trust['networkID'] as String?,
      publicKey: trust['publicKey'] as String?,
      expiresAt: expiresAt,
      trustJson: trustRaw.trim(),
      policy: policy,
    );
  } on Object {
    return null;
  }
}
