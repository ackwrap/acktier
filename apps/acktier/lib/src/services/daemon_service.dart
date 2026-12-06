import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'center.dart';
import 'desktop.dart';
import 'desktop_node_config.dart';
import 'local_node.dart';

enum DaemonAction { start, stop, restart }

typedef SavedEnrollment = ({
  bool ready,
  bool pending,
  String serverUrl,
  String nodeKey,
  String hostname,
});

/// Snapshot of the host OS service (`Windows SCM`, `systemd`, or `launchd`) reported by `acktierd service status --json`.
class DaemonServiceStatus {
  const DaemonServiceStatus({
    required this.backend,
    required this.serviceName,
    required this.installed,
    required this.running,
    required this.state,
    required this.ipcAddr,
    required this.statePath,
    required this.logPath,
    this.pid,
  });

  factory DaemonServiceStatus.fromJson(Json map) {
    return DaemonServiceStatus(
      backend: '${map['backend'] ?? ''}',
      serviceName: '${map['serviceName'] ?? ''}',
      installed: map['installed'] == true,
      running: map['running'] == true,
      state: '${map['state'] ?? 'Unknown'}',
      ipcAddr: '${map['ipcAddr'] ?? ''}',
      statePath: '${map['statePath'] ?? ''}',
      logPath: '${map['logPath'] ?? ''}',
      pid: map['pid'] as int?,
    );
  }

  final String backend;
  final String serviceName;
  final bool installed;
  final bool running;
  final String state;
  final String ipcAddr;
  final String statePath;
  final String logPath;
  final int? pid;
}

bool serviceMatchesEndpoint(
  LocalNodeClient client,
  DaemonServiceStatus? service,
) =>
    service?.installed == true &&
    (client.isAutoMode || service?.ipcAddr == client.activeEndpoint);

String? enrollmentStatePath(
  LocalNodeClient client,
  DaemonServiceStatus? service,
) {
  if (!client.targetsLocalDaemon) return null;
  if (service?.installed != true) return desktopDaemonStatePath();
  if (!serviceMatchesEndpoint(client, service)) return null;
  final path = service!.statePath;
  return path.isEmpty ? null : path;
}

Future<SavedEnrollment?> querySavedEnrollment(
  String executable,
  String path,
) async {
  try {
    final output = await DesktopDaemon(executable)
        .run(['join', '--status', '--state=$path']);
    final status = jsonDecode(output) as Json;
    return (
      ready: status['ready'] == true,
      pending: status['pending'] == true,
      serverUrl: status['serverUrl'] as String? ?? '',
      nodeKey: status['nodeKey'] as String? ?? '',
      hostname: status['hostname'] as String? ?? '',
    );
  } on Object {
    return null;
  }
}

Future<void> joinCenterBeforeStartup(
  LocalNodeClient client,
  String executable,
  Json request, {
  DesktopNodeConfig? nodeConfig,
}) async {
  final allowInsecureHttp =
      request['allowInsecureHttp'] == true ||
      nodeConfig?.allowInsecureHttp == true;
  final payload = <String, dynamic>{
    ...request,
    'trustOnFirstUse': true,
    if (allowInsecureHttp) 'allowInsecureHttp': true,
  }
    ..remove('enrollmentTrust')
    ..remove('ownerTrustFile');
  final tlsCa = nodeConfig?.tlsCaPath.trim() ?? '';
  final env = tlsCa.isEmpty ? null : {'ACKTIER_TLS_CA': tlsCa};
  if (await _daemonReachable(client)) {
    await client.up(payload);
    if (!hasCenterAuthorization(await client.status())) {
      throw const AppFailure('daemon_enrollment_unverified');
    }
    return;
  }
  if (!client.targetsLocalDaemon) throw const AppFailure('daemon_local_only');
  final service = await queryDaemonServiceStatus(executable);
  if (serviceMatchesEndpoint(client, service)) {
    await controlDaemonService(executable, 'join', input: jsonEncode(payload));
    return;
  }
  final path = enrollmentStatePath(client, service);
  if (path == null) throw const AppFailure('daemon_service_unmatched');
  await DesktopDaemon(executable).run(
    ['join', '--state=$path'],
    input: jsonEncode(payload),
    environment: env,
  );
  if ((await querySavedEnrollment(executable, path))?.ready != true) {
    throw const AppFailure('daemon_enrollment_unverified');
  }
}

Future<void> completeTrustedLocalSetup(
  LocalNodeClient client,
  String executable,
  TrustedNodeIdentity signing, {
  DesktopNodeConfig? nodeConfig,
}) async {
  if (!client.targetsLocalDaemon) throw const AppFailure('daemon_local_only');
  final center = signing.centerUrl;
  if (center == null) throw const AppFailure('trusted_identity_unavailable');
  final status = await _daemonStatusIfReachable(client);
  if (status != null) {
    if (!signing.usesCenter(status['serverUrl'] as String?)) {
      throw const AppFailure('trusted_local_profile_in_use');
    }
    if (!hasCenterAuthorization(status)) {
      // A live daemon owns its state file. It can reconnect with existing
      // signed membership without a second enrollment or policy publication.
      await joinCenterBeforeStartup(
        client,
        executable,
        {'serverUrl': center},
        nodeConfig: nodeConfig,
      );
    }
    return;
  }
  final service = await queryDaemonServiceStatus(executable);
  final path = enrollmentStatePath(client, service);
  if (path == null) throw const AppFailure('daemon_service_unmatched');
  if (service?.running == true) {
    throw const AppFailure('trusted_local_profile_in_use');
  }
  final saved = await querySavedEnrollment(executable, path);
  if (saved?.ready == true && !signing.usesCenter(saved?.serverUrl)) {
    throw const AppFailure('trusted_local_profile_in_use');
  }
  if (saved?.ready != true) {
    final signerCore = signing.daemonExecutable ?? executable;
    final allowHttp = nodeConfig?.allowInsecureHttp == true;
    await TrustedNode(
      DesktopDaemon(signerCore),
      centerOrigin(center, allowInsecureHttp: allowHttp),
      signing.directory,
      allowInsecureHttp: allowHttp,
      tlsCaPath: nodeConfig?.tlsCaPath ?? '',
    ).command('join-local', flags: ['--state=$path']);
    if ((await querySavedEnrollment(executable, path))?.ready != true) {
      throw const AppFailure('daemon_enrollment_unverified');
    }
  }
  await changeLocalDaemon(
    client,
    executable,
    DaemonAction.start,
    nodeConfig: nodeConfig,
  );
  await _waitForDaemon(DaemonAction.start, () async {
    final running = await _daemonStatusIfReachable(client);
    return hasCenterAuthorization(running) &&
        signing.usesCenter(running?['serverUrl'] as String?);
  });
}

/// Moves an enrolled desktop daemon to the OS service without running both.
Future<void> installLocalDaemonService(
  LocalNodeClient client,
  String executable, {
  DesktopNodeConfig? nodeConfig,
}) async {
  if (!client.targetsLocalDaemon) throw const AppFailure('daemon_local_only');
  final service = await queryDaemonServiceStatus(executable);
  if (service == null) throw const AppFailure('daemon_service_status_unknown');
  if (service.installed) return;

  final path = desktopDaemonStatePath();
  final enrollment = await querySavedEnrollment(executable, path);
  if (enrollment == null || !enrollment.ready) {
    throw const AppFailure('daemon_join_required');
  }
  final running = await _daemonStatusIfReachable(client);
  if (running != null) {
    final instance = await client.daemonInstance();
    if (instance == null) throw const AppFailure('daemon_shutdown_unsupported');
    if (!_matchesEnrollment(running, enrollment)) {
      throw const AppFailure('daemon_service_profile_mismatch');
    }
    if (instance.systemService) {
      throw const AppFailure('daemon_shutdown_unsupported');
    }
    await client.shutdown();
    await _waitForDaemon(DaemonAction.stop, () async {
      return !await _daemonReachable(client);
    });
  }

  try {
    await controlDaemonService(
      executable,
      'install',
      extraArgs: [
        '--import-enrollment=$path',
        '--require-joined',
        if (nodeConfig != null) _desktopOptionsArgument(nodeConfig),
      ],
    );
  } catch (error) {
    // A timed-out elevation may still complete. Restart only after a definite
    // failure when the service manager confirms there is no installed unit.
    if (running != null &&
        !(error is AppFailure && error.code == 'timeout') &&
        (await queryDaemonServiceStatus(executable))?.installed == false) {
      try {
        await changeLocalDaemon(
          client,
          executable,
          DaemonAction.start,
          nodeConfig: nodeConfig,
        );
      } catch (recoveryError) {
        throw AppFailure(
          'daemon_service_recovery_failed',
          '$error; $recoveryError',
        );
      }
    }
    rethrow;
  }

  await _waitForDaemon(DaemonAction.start, () async {
    final installed = await queryDaemonServiceStatus(executable);
    if (installed?.installed != true || installed?.running != true) {
      return false;
    }
    if (!serviceMatchesEndpoint(client, installed)) return true;
    final status = await _daemonStatusIfReachable(client);
    if (status == null || !_matchesEnrollment(status, enrollment)) return false;
    final instance = await client.daemonInstance();
    return instance?.systemService == true && instance?.pid == installed?.pid;
  });
}

bool _matchesEnrollment(Json status, SavedEnrollment enrollment) {
  if (status['serverUrl'] != enrollment.serverUrl) return false;
  if (status['selfNodePublicKey'] case final String key) {
    return key == enrollment.nodeKey;
  }
  // Older cores report the nodekey: prefix and only the first four bytes.
  const shortKeyLength = 16;
  return enrollment.nodeKey.length > shortKeyLength &&
      status['selfNodeKey'] == enrollment.nodeKey.substring(0, shortKeyLength);
}

/// Controls the local daemon selected in the desktop console.
Future<void> changeLocalDaemon(
  LocalNodeClient client,
  String executable,
  DaemonAction action, {
  DesktopNodeConfig? nodeConfig,
}) async {
  if (!client.targetsLocalDaemon) throw const AppFailure('daemon_local_only');
  final service = await queryDaemonServiceStatus(executable);
  final configuredService = serviceMatchesEndpoint(client, service);

  Json? liveStatus;
  try {
    liveStatus = await _daemonStatusIfReachable(client);
  } on AppFailure catch (error) {
    if (!configuredService || error.code != 'local_unauthorized') rethrow;
  }
  final reachable = liveStatus != null;
  final instance = reachable && action != DaemonAction.start
      ? await client.daemonInstance()
      : null;
  final useService = switch (instance?.systemService) {
    true => service?.installed == true && service?.pid == instance?.pid,
    false => false,
    null => configuredService && (!reachable || service?.running == true),
  };
  if (instance?.systemService == true && !useService) {
    throw const AppFailure('daemon_service_unmatched');
  }

  if (useService) {
    if (action == DaemonAction.start && reachable) return;
    await controlDaemonService(
      executable,
      action.name,
      extraArgs: action == DaemonAction.stop
          ? const []
          : [
              '--require-joined',
              if (nodeConfig != null) _desktopOptionsArgument(nodeConfig),
            ],
    );
    if (!reachable && action != DaemonAction.start) {
      // The configured endpoint may be inaccessible or different from the service's.
      await _waitForDaemon(action, () async {
        final status = await queryDaemonServiceStatus(executable);
        if (status == null) return false;
        return action == DaemonAction.stop
            ? !status.running
            : status.running &&
                  (service?.pid == null || status.pid != service?.pid);
      });
      return;
    }
  } else {
    switch (action) {
      case DaemonAction.start:
        if (reachable) return;
        if (service?.installed == true) {
          throw const AppFailure('daemon_service_unmatched');
        }
        final enrollment = await querySavedEnrollment(
          executable,
          desktopDaemonStatePath(),
        );
        if (enrollment?.ready != true) {
          throw const AppFailure('daemon_join_required');
        }
        await _launchForEndpoint(client, executable, nodeConfig: nodeConfig);
      case DaemonAction.stop:
        if (!reachable) return;
        await client.shutdown();
      case DaemonAction.restart:
        if (!reachable) throw const AppFailure('daemon_unreachable');
        if (instance == null) {
          throw const AppFailure('daemon_restart_unsupported');
        }
        final authorized = hasCenterAuthorization(liveStatus);
        if (!authorized || nodeConfig != null) {
          final enrollment = await querySavedEnrollment(
            executable,
            desktopDaemonStatePath(),
          );
          if (!authorized &&
              (liveStatus['wantRunning'] != true ||
                  enrollment?.ready != true)) {
            throw const AppFailure('daemon_join_required');
          }
          if (nodeConfig != null) {
            if (enrollment == null ||
                !enrollment.ready ||
                !_matchesEnrollment(liveStatus, enrollment)) {
              throw const AppFailure('daemon_service_profile_mismatch');
            }
            await _configureManualDaemon(executable, nodeConfig);
          }
        }
        await client.restart();
    }
  }

  await _waitForDaemon(action, () async {
    if (action == DaemonAction.restart && instance != null) {
      final next = await client.daemonInstance();
      return next != null &&
          next.id != instance.id &&
          next.systemService == instance.systemService;
    }
    return await _daemonReachable(client) == (action != DaemonAction.stop);
  });
}

Future<bool> _daemonReachable(LocalNodeClient client) async =>
    await _daemonStatusIfReachable(client) != null;

Future<Json?> _daemonStatusIfReachable(LocalNodeClient client) async {
  try {
    return await client.status();
  } on AppFailure catch (error) {
    if (error.code != 'daemon_unreachable') rethrow;
    return null;
  }
}

Future<void> _launchForEndpoint(
  LocalNodeClient client,
  String executable, {
  DesktopNodeConfig? nodeConfig,
}) async {
  final endpoint = client.activeEndpoint;
  final uri = client.isKernelIpc ? null : Uri.parse(endpoint);
  if (nodeConfig != null) {
    await _configureManualDaemon(executable, nodeConfig);
  }
  return launchLocalDaemon(
    executable,
    apiAddr: uri == null
        ? (client.isAutoMode ? '127.0.0.1:41920' : '')
        : Uri(host: uri.host, port: uri.hasPort ? uri.port : 41920).authority,
    ipcAddr: client.isKernelIpc && !client.isAutoMode ? endpoint : 'auto',
  );
}

String _desktopOptionsArgument(DesktopNodeConfig config) =>
    '--desktop-options=${jsonEncode(config.toDaemonOptions())}';

Future<void> _configureManualDaemon(
  String executable,
  DesktopNodeConfig config,
) async {
  await DesktopDaemon(executable).run([
    'service',
    'configure-desktop',
    '--state=${desktopDaemonStatePath()}',
    _desktopOptionsArgument(config),
  ]);
}

/// Stops any running local daemon/service and removes the local enrollment
/// state file (plus trusted-node signing files if paired).
Future<void> deleteLocalEnrollment(
  LocalNodeClient client,
  String executable, {
  TrustedNodeIdentity? trusted,
}) async {
  if (!client.targetsLocalDaemon) throw const AppFailure('daemon_local_only');
  final service = await queryDaemonServiceStatus(executable);
  if (service == null) throw const AppFailure('daemon_service_status_unknown');
  final statePath = enrollmentStatePath(client, service);
  if (statePath == null) throw const AppFailure('daemon_service_unmatched');
  // Confirm the selected daemon actually exited before touching its state.
  final live = await _daemonStatusIfReachable(client);
  if (live != null) {
    final instance = await client.daemonInstance();
    if (instance == null) {
      throw const AppFailure('daemon_shutdown_unsupported');
    }
    if (instance.systemService != service.installed ||
        (instance.systemService && instance.pid != service.pid)) {
      throw const AppFailure('daemon_service_profile_mismatch');
    }
    final enrollment = await querySavedEnrollment(executable, statePath);
    if (enrollment == null || !_matchesEnrollment(live, enrollment)) {
      throw const AppFailure('daemon_service_profile_mismatch');
    }
  }
  if (live != null || service.running) {
    await changeLocalDaemon(client, executable, DaemonAction.stop);
  }
  if (service.installed) {
    final stopped = await queryDaemonServiceStatus(executable);
    if (stopped?.installed != true || stopped!.statePath != statePath) {
      throw const AppFailure('daemon_service_unmatched');
    }
    if (stopped.running) throw const AppFailure('daemon_stop_timeout');
    await controlDaemonService(
      executable,
      'forget-enrollment',
      extraArgs: ['--expected-state=$statePath'],
    );
  } else {
    await _deleteEnrollmentFile(File(statePath));
  }

  if (trusted != null) {
    final dir = Directory(trusted.directory);
    for (final name in const [
      'signer.json',
      'trust.json',
      'policy.json',
      'authorization.json',
      'connection.json',
      'renewal.json',
    ]) {
      await _deleteEnrollmentFile(File.fromUri(dir.uri.resolve(name)));
    }
  }
}

Future<void> _deleteEnrollmentFile(File file) async {
  try {
    await file.delete();
  } on PathNotFoundException {
    // A retry may have nothing left to delete.
  }
}

Future<void> _waitForDaemon(
  DaemonAction action,
  Future<bool> Function() ready,
) async {
  final elapsed = Stopwatch()..start();
  while (elapsed.elapsed < const Duration(seconds: 15)) {
    try {
      if (await ready()) return;
    } on AppFailure catch (error) {
      if (error.code != 'daemon_unreachable' && error.code != 'timeout') {
        rethrow;
      }
    }
    await Future<void>.delayed(const Duration(milliseconds: 300));
  }
  throw AppFailure('daemon_${action.name}_timeout');
}

/// Queries `acktierd service status --json` without requiring administrator privileges.
Future<DaemonServiceStatus?> queryDaemonServiceStatus(String executable) async {
  try {
    final res = await Process.run(executable.trim(), const [
      'service',
      'status',
      '--json',
    ], runInShell: false).timeout(const Duration(seconds: 4));
    if (res.exitCode != 0) return null;
    final decoded = jsonDecode('${res.stdout}'.trim());
    if (decoded is Json) {
      return DaemonServiceStatus.fromJson(decoded);
    }
    return null;
  } on Object {
    return null;
  }
}

/// Executes an `acktierd service` command,
/// automatically requesting native OS privilege elevation (UAC on Windows, pkexec on Linux,
/// AppleScript authorization on macOS) when standard execution lacks permission.
Future<void> controlDaemonService(
  String executable,
  String action, {
  List<String> extraArgs = const [],
  String? input,
}) async {
  final exe = executable.trim();
  final args = ['service', action, ...extraArgs];
  try {
    await DesktopDaemon(exe).run(
      args,
      input: input,
      timeout: Duration(
        seconds: action == 'restart' || action == 'join' ? 40 : 15,
      ),
    );
  } on ProcessException catch (e) {
    throw AppFailure('daemon_binary_missing', e.message);
  } on AppFailure catch (error) {
    if (error.code != 'daemon_failed') rethrow;
    final errText = error.detail ?? '';
    final enrollmentFailure = _serviceEnrollmentFailure(errText);
    if (enrollmentFailure != null) throw enrollmentFailure;
    final lower = errText.toLowerCase();
    final needsAdmin =
        lower.contains('access is denied') ||
        lower.contains('administrator') ||
        lower.contains('permission denied') ||
        lower.contains('interactive authentication required') ||
        lower.contains('authentication is required') ||
        lower.contains('operation not permitted') ||
        lower.contains('run as root') ||
        lower.contains('run with sudo') ||
        lower.contains('拒绝访问');

    if (!needsAdmin) {
      throw AppFailure(
        'service_control_failed',
        errText.isEmpty ? 'acktierd service $action failed' : errText,
      );
    }
    try {
      if (input == null) {
        await _runElevatedServiceCommand(exe, args);
      } else {
        // The elevated process does not inherit our stdin. Stage it with the
        // core's owner-only file permissions instead of including it in argv.
        final directory = await Directory.systemTemp.createTemp(
          'acktier-join-',
        );
        final path = directory.uri.resolve('request.json').toFilePath();
        try {
          await DesktopDaemon(exe)
              .run(['join', '--stage-request=$path'], input: input);
          await _runElevatedServiceCommand(exe, [
            ...args,
            '--request-file=$path',
          ]);
        } finally {
          await directory.delete(recursive: true);
        }
      }
    } on TimeoutException {
      throw const AppFailure('timeout');
    } on ProcessException catch (e) {
      throw AppFailure('service_elevation_failed', e.message);
    }
  }
}

AppFailure? _serviceEnrollmentFailure(String detail, {int? exitCode}) {
  final lower = detail.toLowerCase();
  // Windows elevation returns the Go command's exit status without its stderr.
  if (exitCode == 20 ||
      lower.contains('join an acktier center before starting')) {
    return const AppFailure('daemon_join_required');
  }
  if (exitCode == 21 || lower.contains('waiting for owner approval')) {
    return const AppFailure('daemon_enrollment_pending');
  }
  return null;
}

Future<void> _runElevatedServiceCommand(
  String executable,
  List<String> args,
) async {
  if (Platform.isWindows) {
    final escapedExe = executable.replaceAll("'", "''");
    final argLiteral = args
        .map(_quoteWindowsArgument)
        .join(' ')
        .replaceAll("'", "''");
    final script =
        "\$ErrorActionPreference = 'Stop'; "
        "\$p = Start-Process -FilePath '$escapedExe' -ArgumentList '$argLiteral' -Verb RunAs -PassThru -Wait; "
        "exit \$p.ExitCode";
    final res = await Process.run('powershell.exe', [
      '-NoProfile',
      '-NonInteractive',
      '-Command',
      script,
    ], runInShell: false).timeout(const Duration(seconds: 90));
    if (res.exitCode != 0) {
      final failure = _serviceEnrollmentFailure('', exitCode: res.exitCode);
      if (failure != null) throw failure;
      throw AppFailure(
        'service_elevation_failed',
        'UAC elevation cancelled or service command failed (code ${res.exitCode}).',
      );
    }
    return;
  }

  if (Platform.isLinux) {
    final res = await Process.run('pkexec', [
      executable,
      ...args,
    ], runInShell: false).timeout(const Duration(seconds: 90));
    if (res.exitCode != 0) {
      final detail = '${res.stderr}'.trim();
      throw _serviceEnrollmentFailure(detail, exitCode: res.exitCode) ??
          switch (res.exitCode) {
            126 => AppFailure('service_authorization_cancelled', detail),
            127 => AppFailure('service_authorization_unavailable', detail),
            _ => AppFailure('service_control_failed', detail),
          };
    }
    return;
  }

  if (Platform.isMacOS) {
    String shQuote(String s) => "'${s.replaceAll("'", r"'\''")}'";
    final cmdLine = [executable, ...args].map(shQuote).join(' ');
    final appleScript =
        'do shell script ${jsonEncode(cmdLine)} with administrator privileges';
    final res = await Process.run('osascript', [
      '-e',
      appleScript,
    ], runInShell: false).timeout(const Duration(seconds: 90));
    if (res.exitCode != 0) {
      final detail = '${res.stderr}'.trim();
      throw _serviceEnrollmentFailure(detail) ??
          AppFailure('service_elevation_failed', detail);
    }
  }
}

String _quoteWindowsArgument(String arg) {
  if (arg.isNotEmpty && !arg.contains(RegExp(r'[\s"]'))) return arg;
  final escaped = arg
      .replaceAllMapped(RegExp(r'(\\*)"'), (match) => '${match[1]! * 2}\\"')
      .replaceAllMapped(RegExp(r'\\+$'), (match) => match[0]! * 2);
  return '"$escaped"';
}
