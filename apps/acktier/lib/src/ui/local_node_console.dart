import 'dart:async';
import 'dart:io';

import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import '../services/daemon_service.dart';
import '../services/desktop_settings.dart';
import '../services/enrollment_trust.dart';
import '../services/local_node.dart';
import 'cockpit_widgets.dart';
import 'connection.dart';
import 'desktop_pages.dart';
import 'desktop_tray.dart';
import 'local_node_enrollment.dart';
import 'theme.dart';
import 'local_node_lab_view.dart';
import 'local_node_overview.dart';
import 'local_node_pages.dart';
import 'local_node_peers_view.dart';
import 'navigation.dart';
import 'shared.dart';
import 'trusted_acl_studio.dart';

class LocalNodeConsole extends StatefulWidget {
  const LocalNodeConsole({
    super.key,
    this.client,
    this.autoPoll = true,
    this.initialTrustedNode,
    this.initialTrustedPolicy,
    this.detectTrustedOnDisk = true,
    this.enableTray = false,
    this.settings,
    this.completeTrustedSetup = completeTrustedLocalSetup,
  });

  final LocalNodeClient? client;
  final bool autoPoll;
  final TrustedNodeIdentity? initialTrustedNode;
  final Json? initialTrustedPolicy;
  final bool detectTrustedOnDisk;
  final bool enableTray;
  final DesktopSettings? settings;
  final Future<void> Function(
    LocalNodeClient client,
    String executable,
    TrustedNodeIdentity identity,
  )
  completeTrustedSetup;

  @override
  State<LocalNodeConsole> createState() => _LocalNodeConsoleState();
}

class _LocalNodeConsoleState extends State<LocalNodeConsole> {
  late final EnrollmentTrustStore _trustStore;
  late LocalNodeClient _client;
  late bool _ownsClient;
  late String _executable;
  String _endpointSetting = '';
  String _trustedDirInput = '';
  TrustedNodeIdentity? _trustedNode;
  DaemonServiceStatus? _serviceStatus;
  SavedEnrollment? _enrollment;
  StreamSubscription<Json>? _watchSub;
  Timer? _reconnectTimer;
  Timer? _fallbackPollTimer;
  int _watchGeneration = 0;

  Json? _status;
  Json? _mesh;
  Object? _error;
  bool _busy = false;
  bool _refreshing = false;
  bool _logsPaused = false;
  bool _streamingActive = false;
  int _navIndex = 0;

  final List<double> _rxSeries = [];
  final List<double> _txSeries = [];
  final List<({String time, String level, String tag, String message})> _logs =
      [];
  final Set<String> _seenDaemonLogKeys = <String>{};
  Map<String, ({int rx, int tx})>? _lastPeerCounters;
  final Stopwatch _sampleClock = Stopwatch()..start();
  int? _lastSampleAtMs;

  @override
  void initState() {
    super.initState();
    _trustStore = EnrollmentTrustStore()..addListener(_trustChanged);
    _ownsClient = widget.client == null;
    _executable = defaultDaemonExecutable();
    _client = widget.client ?? LocalNodeClient(daemonExecutable: _executable);
    _endpointSetting = _client.isAutoMode ? '' : _client.activeEndpoint;
    _trustedNode =
        widget.initialTrustedNode ??
        (widget.detectTrustedOnDisk ? _detectTrustedNode() : null);
    _trustedDirInput = _trustedNode?.directory ?? '';
    _appendLog(
      'INFO',
      'ipc',
      'Connecting via ${_client.isKernelIpc ? 'Kernel IPC' : 'Loopback HTTP'} (${_client.activeEndpoint})',
    );

    if (widget.autoPoll) {
      unawaited(_refreshServiceStatus());
      _startLiveWatch();
    } else {
      unawaited(_refresh());
    }
  }

  @override
  void dispose() {
    _stopLiveWatch();
    _trustStore.dispose();
    if (_ownsClient) _client.close();
    super.dispose();
  }

  void _trustChanged() {
    if (mounted) setState(() {});
  }

  void _stopLiveWatch() {
    _watchGeneration++;
    _reconnectTimer?.cancel();
    _reconnectTimer = null;
    _fallbackPollTimer?.cancel();
    _fallbackPollTimer = null;
    final sub = _watchSub;
    _watchSub = null;
    if (sub != null) {
      unawaited(
        sub.cancel().catchError((Object error) {
          if (error is! AppFailure || error.code != 'daemon_unreachable') {
            debugPrint('Could not close the AckTier status stream: $error');
          }
        }),
      );
    }
    _streamingActive = false;
  }

  void _startLiveWatch() {
    _stopLiveWatch();
    if (!widget.autoPoll || !mounted) return;
    final gen = _watchGeneration;

    _watchSub = _client.watch().listen(
      (event) {
        if (!mounted || gen != _watchGeneration) return;
        _handleWatchEvent(event);
      },
      onError: (Object err) {
        if (!mounted || gen != _watchGeneration) return;
        _streamingActive = false;
        if (err is AppFailure && err.code == 'watch_unsupported') {
          unawaited(_refresh(silent: true));
          _fallbackPollTimer ??= Timer.periodic(const Duration(seconds: 4), (
            _,
          ) {
            if (!_busy && !_refreshing) {
              unawaited(_refresh(silent: true));
            }
          });
          return;
        }
        _handleStatusFailure(err);
        _scheduleWatchReconnect(gen);
      },
      onDone: () {
        if (!mounted || gen != _watchGeneration) return;
        _streamingActive = false;
        if (_fallbackPollTimer != null) return;
        if (_status != null) setState(_clearDaemonStatus);
        _scheduleWatchReconnect(gen);
      },
    );
  }

  void _scheduleWatchReconnect(int gen) {
    _reconnectTimer?.cancel();
    _reconnectTimer = Timer(const Duration(milliseconds: 2200), () {
      if (!mounted || gen != _watchGeneration) return;
      _startLiveWatch();
    });
  }

  void _handleWatchEvent(Json event) {
    final type = '${event['type'] ?? ''}';
    if (type == 'snapshot') {
      final st = event['status'];
      final mesh = event['mesh'];
      final logs = event['logs'];
      if (logs is List) {
        _ingestDaemonLogs(logs.whereType<Json>());
      }
      if (st is Json) {
        _recordTelemetrySample(st);
        setState(() {
          _streamingActive = true;
          _status = st;
          _mesh = hasCenterAuthorization(st) && mesh is Json ? mesh : null;
          _error = null;
        });
      }
      return;
    }

    if (type == 'log') {
      final logItem = event['log'];
      if (logItem is Json) {
        setState(() {
          _ingestDaemonLogs([logItem]);
        });
      }
    }
  }

  void _ingestDaemonLogs(Iterable<Json> items) {
    if (_logsPaused) return;
    for (final item in items) {
      final rawTime = '${item['time'] ?? ''}';
      final rawLevel = '${item['level'] ?? 'INFO'}'.toUpperCase();
      final level = rawLevel == 'ERROR' ? 'ERR' : rawLevel;
      final source = '${item['source'] ?? 'daemon'}';
      final message = '${item['message'] ?? ''}'.trim();
      if (message.isEmpty) continue;

      final dedupKey = '$rawTime|$source|$message';
      if (!_seenDaemonLogKeys.add(dedupKey)) continue;
      if (_seenDaemonLogKeys.length > 600) {
        _seenDaemonLogKeys.remove(_seenDaemonLogKeys.first);
      }

      var formattedTime = rawTime;
      final parsed = DateTime.tryParse(rawTime)?.toLocal();
      if (parsed != null) {
        formattedTime =
            '${parsed.hour.toString().padLeft(2, '0')}:${parsed.minute.toString().padLeft(2, '0')}:${parsed.second.toString().padLeft(2, '0')}';
      } else if (formattedTime.isEmpty) {
        final now = DateTime.now();
        formattedTime =
            '${now.hour.toString().padLeft(2, '0')}:${now.minute.toString().padLeft(2, '0')}:${now.second.toString().padLeft(2, '0')}';
      }
      _logs.insert(0, (
        time: formattedTime,
        level: level,
        tag: source,
        message: message,
      ));
      if (_logs.length > 200) _logs.removeLast();
    }
  }

  void _appendLog(String level, String tag, String message) {
    if (_logsPaused) return;
    final now = DateTime.now();
    final t =
        '${now.hour.toString().padLeft(2, '0')}:${now.minute.toString().padLeft(2, '0')}:${now.second.toString().padLeft(2, '0')}';
    _logs.insert(0, (time: t, level: level, tag: tag, message: message));
    if (_logs.length > 200) _logs.removeLast();
  }

  Future<void> _refreshServiceStatus() async {
    final executable = _executable;
    final client = _client;
    final st = await queryDaemonServiceStatus(executable);
    final path = enrollmentStatePath(client, st);
    final enrollment = path == null
        ? null
        : await querySavedEnrollment(executable, path);
    if (!mounted || executable != _executable || client != _client) return;
    setState(() {
      _serviceStatus = st;
      _enrollment = enrollment;
    });
  }

  String? get _savedCenterUrl => [
    _status?['serverUrl'],
    _enrollment?.serverUrl,
  ].whereType<String>().where((value) => value.isNotEmpty).firstOrNull;

  TrustedNodeIdentity? _detectTrustedNode({String? explicitDir}) {
    final settings = widget.settings;
    if (settings != null) {
      return settings.detectTrustedNode(explicitDir: explicitDir);
    }
    return detectLocalTrustedNode(explicitDir: explicitDir);
  }

  void _refreshLocalState() {
    unawaited(_refresh());
    if (widget.autoPoll) unawaited(_refreshServiceStatus());
  }

  void _redetectTrustedNode({String? explicitDir, bool notify = false}) {
    if (!widget.detectTrustedOnDisk && widget.initialTrustedNode != null) {
      return;
    }
    final next = _detectTrustedNode(
      explicitDir: explicitDir ?? _trustedDirInput,
    );
    setState(() {
      if (explicitDir != null) _trustedDirInput = explicitDir.trim();
      if (_navIndex >= 2 && (_trustedNode == null) != (next == null)) {
        _navIndex += next == null ? -1 : 1;
      }
      _trustedNode = next;
    });
    if (notify && mounted) {
      showNotice(
        context,
        next != null
            ? 'Trusted node detected — Policy & ACL unlocked'
            : 'No paired trusted-node signing directory found',
      );
    }
  }

  Future<void> _refresh({bool silent = false}) async {
    if (_refreshing) return;
    _refreshing = true;
    final client = _client;
    final generation = _watchGeneration;
    if (!silent && mounted) setState(() => _error = null);
    try {
      final status = await client.status();
      if (!mounted || generation != _watchGeneration) return;
      Json? mesh;
      if (hasCenterAuthorization(status)) {
        try {
          mesh = await client.mesh();
        } catch (error) {
          if (error is AppFailure && error.code == 'daemon_ipc_unverified') {
            rethrow;
          }
        }
      }
      if (!mounted || generation != _watchGeneration) return;
      _recordTelemetrySample(status);
      setState(() {
        _status = status;
        _mesh = mesh;
        _error = null;
      });
    } catch (error) {
      if (!mounted || generation != _watchGeneration) return;
      _handleStatusFailure(error);
    } finally {
      _refreshing = false;
    }
  }

  void _handleStatusFailure(Object error) {
    if (_status != null && widget.autoPoll) unawaited(_refreshServiceStatus());
    setState(() {
      _clearDaemonStatus();
      _error = error is AppFailure && error.code == 'daemon_unreachable'
          ? null
          : error;
    });
  }

  void _clearDaemonStatus() {
    _status = null;
    _mesh = null;
    _resetTelemetry();
  }

  void _resetTelemetry() {
    _rxSeries.clear();
    _txSeries.clear();
    _lastPeerCounters = null;
    _lastSampleAtMs = null;
  }

  void _recordTelemetrySample(Json status) {
    if (!hasCenterAuthorization(status) || !status.containsKey('peers')) {
      _resetTelemetry();
      return;
    }
    final counters = <String, ({int rx, int tx})>{};
    for (final peer in status['peers'] as List? ?? const []) {
      if (peer
          case {
            'nodeKey': final String key,
            'rxBytes': final int rx,
            'txBytes': final int tx,
          }
          when key.isNotEmpty && rx >= 0 && tx >= 0) {
        counters[key] = (rx: rx, tx: tx);
      } else {
        _resetTelemetry();
        return;
      }
    }
    if (counters.isEmpty) {
      _resetTelemetry();
      return;
    }
    final previous = _lastPeerCounters;
    final now = _sampleClock.elapsedMilliseconds;
    final lastSampleAt = _lastSampleAtMs;
    if (previous != null && lastSampleAt != null) {
      final continuous =
          previous.length == counters.length &&
          counters.entries.every((entry) {
            final old = previous[entry.key];
            return old != null &&
                old.rx <= entry.value.rx &&
                old.tx <= entry.value.tx;
          });
      final elapsedMs = now - lastSampleAt;
      if (!continuous) {
        _resetTelemetry();
      } else if (elapsedMs > 200) {
        var received = 0;
        var sent = 0;
        for (final entry in counters.entries) {
          final old = previous[entry.key]!;
          received += entry.value.rx - old.rx;
          sent += entry.value.tx - old.tx;
        }
        _rxSeries.add(received * 8 / elapsedMs / 1000);
        _txSeries.add(sent * 8 / elapsedMs / 1000);
        if (_rxSeries.length > 16) {
          _rxSeries.removeAt(0);
          _txSeries.removeAt(0);
        }
      } else {
        return;
      }
    }
    _lastPeerCounters = counters;
    _lastSampleAtMs = now;
  }

  Future<bool> _runAction(
    Future<void> Function() task, {
    String? notice,
    bool notifyFailure = false,
  }) async {
    if (_busy) return false;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await task();
      if (notice != null) {
        _appendLog('INFO', 'action', notice);
        if (mounted) showNotice(context, notice);
      }
      await _refresh(silent: true);
      return true;
    } catch (error) {
      _appendLog('ERR', 'action', '$error');
      if (mounted) {
        setState(() => _error = error);
        if (notifyFailure) showNotice(context, describeFailure(context, error));
      }
      return false;
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _startDaemon() async {
    await _changeDaemon(DaemonAction.start);
  }

  Future<bool> _changeDaemon(DaemonAction action) => _runAction(
    () async {
      _stopLiveWatch();
      try {
        await changeLocalDaemon(_client, _executable, action);
        if (mounted) setState(_clearDaemonStatus);
      } finally {
        await _refreshServiceStatus();
        if (widget.autoPoll && mounted) _startLiveWatch();
      }
    },
    notice: switch (action) {
      DaemonAction.start => 'Local daemon started',
      DaemonAction.stop => 'Local daemon stopped',
      DaemonAction.restart => 'Local daemon restarted',
    },
    notifyFailure: true,
  );

  Future<void> _controlOsService(String action, String notice) async {
    await _runAction(
      () async {
        await controlDaemonService(
          _executable,
          action,
          extraArgs: action == 'install'
              ? [
                  '--import-enrollment=${desktopDaemonStatePath()}',
                  '--require-joined',
                ]
              : const [],
        );
        await _refreshServiceStatus();
        if (action == 'install') {
          for (var i = 0; i < 8; i++) {
            await Future<void>.delayed(const Duration(milliseconds: 300));
            try {
              await _client.status();
              break;
            } catch (_) {}
          }
          if (widget.autoPoll) _startLiveWatch();
        } else if (action == 'stop' || action == 'uninstall') {
          await Future<void>.delayed(const Duration(milliseconds: 250));
        }
      },
      notice: notice,
      notifyFailure: true,
    );
  }

  Future<void> _showQuickJoinDialog() async {
    final signing = _trustedNode;
    final server = _savedCenterUrl ?? signing?.centerUrl;
    final body = await showDialog<Json>(
      context: context,
      builder: (context) => LocalNodeJoinDialog(
        serverUrl: server ?? '',
        useSigningCenter: signing?.usesCenter(server) == true,
        hostname: '${_status?['selfName'] ?? ''}',
        executable: _executable,
        trustStore: _trustStore,
      ),
    );
    if (body == null || !mounted) return;
    await _joinCenter(body);
  }

  Future<void> _joinCenter(Json body) => _runAction(
    () async {
      try {
        if (_trustStore.busy) {
          throw const AppFailure('enrollment_trust_busy');
        }
        final trust = _trustStore.documentForJoin(
          body['serverUrl'] as String?,
          _trustedNode,
        );
        await joinCenterBeforeStartup(_client, _executable, {
          ...body,
          'enrollmentTrust': ?trust,
        });
      } on AppFailure catch (error) {
        if (error.detail?.contains('waiting for owner approval') == true) {
          throw const AppFailure('daemon_enrollment_pending');
        }
        if (error.detail?.contains('no owner configured:') == true) {
          throw const AppFailure('daemon_enrollment_trust_missing');
        }
        rethrow;
      } finally {
        await _refreshServiceStatus();
      }
    },
    notice: 'Center enrollment confirmed',
    notifyFailure: true,
  );

  Future<void> _openCenterAdmin() async {
    final identity = await Navigator.of(context).push<TrustedNodeIdentity>(
      MaterialPageRoute(
        builder: (context) => CenterConnection(
          daemonExecutable: _executable,
          onTrustedNodeReady: (identity) => Navigator.of(context).pop(identity),
        ),
      ),
    );
    if (mounted && identity != null) await _useTrustedNode(identity);
  }

  Future<void> _openTrustedNode(String centerUrl) async {
    final signing = _trustedNode;
    final identity = await Navigator.of(context).push<TrustedNodeIdentity>(
      MaterialPageRoute(
        builder: (_) => DesktopConnection(
          trusted: true,
          nodeControlUrl: centerUrl,
          daemonExecutable: signing?.daemonExecutable ?? _executable,
          signingDirectory: signing?.directory,
          recoverTrustedConnection:
              signing != null && signing.centerUrl == null,
        ),
      ),
    );
    if (mounted && identity != null) await _useTrustedNode(identity);
  }

  Future<void> _useTrustedNode(TrustedNodeIdentity identity) async {
    setState(() {
      _trustedNode = identity;
      _trustedDirInput = identity.directory;
      _navIndex = 0;
    });
    try {
      widget.settings?.saveTrustedNode(identity);
      showNotice(context, 'Node paired');
    } on IOException {
      showNotice(context, 'Could not save the signing center settings.');
    }
    await _finishTrustedSetup();
  }

  Future<void> _finishTrustedSetup() async {
    final signing = _trustedNode;
    if (signing == null || signing.centerUrl == null) return;
    await _runAction(
      () async {
        _stopLiveWatch();
        try {
          await widget.completeTrustedSetup(_client, _executable, signing);
          final updated = _detectTrustedNode(explicitDir: signing.directory);
          if (mounted &&
              updated != null &&
              updated.directory == signing.directory &&
              updated.publicKey == signing.publicKey &&
              updated.centerUrl == signing.centerUrl) {
            setState(() => _trustedNode = updated);
          }
        } finally {
          if (widget.autoPoll && mounted) {
            await _refreshServiceStatus();
            if (mounted) _startLiveWatch();
          }
        }
      },
      notice: 'Trusted node connected',
      notifyFailure: true,
    );
  }

  void _openTrustedPolicy() => setState(() => _navIndex = 2);

  void _applyDaemonSettings(String apiUrl, String executable) {
    _stopLiveWatch();
    setState(() {
      _clearDaemonStatus();
      _enrollment = null;
      _serviceStatus = null;
      if (_ownsClient) _client.close();
      _ownsClient = true;
      _endpointSetting = apiUrl.trim();
      _executable = executable.trim().isEmpty
          ? defaultDaemonExecutable()
          : executable.trim();
      _client = LocalNodeClient(
        baseUrl: _endpointSetting.isEmpty ? 'auto' : _endpointSetting,
        daemonExecutable: _executable,
      );
    });
    if (widget.autoPoll) {
      unawaited(_refreshServiceStatus());
      _startLiveWatch();
    }
    unawaited(_refresh());
  }

  List<({String badge, String message, String time, PillTone tone})>
  _recentOverviewEvents(BuildContext context) {
    return _logs
        .take(4)
        .map(
          (e) => (
            badge: '[${e.tag}] ${e.level}',
            message: e.message,
            time: e.time,
            tone: switch (e.level) {
              'ERR' => PillTone.danger,
              'WARN' => PillTone.warn,
              _ => PillTone.ok,
            },
          ),
        )
        .toList(growable: false);
  }

  @override
  Widget build(BuildContext context) {
    final authorized = hasCenterAuthorization(_status);
    final connectedLabel = [
      _status?['ipv4'],
      _status?['ipv6'],
      _status?['selfName'],
    ].whereType<String>().where((value) => value.isNotEmpty).firstOrNull;
    final trusted = _trustedNode;
    final ownsConnectedNetwork =
        authorized &&
        trusted?.usesCenter(_status?['serverUrl'] as String?) == true;
    final updateLabel = _streamingActive
        ? 'Live'
        : _fallbackPollTimer != null
        ? 'Auto refresh'
        : null;
    final serviceMatches = serviceMatchesEndpoint(_client, _serviceStatus);
    final daemonRunning =
        _status != null || (serviceMatches && _serviceStatus?.running == true);
    final canControl = !_busy && _client.targetsLocalDaemon;
    final enrolled = _enrollment?.ready == true;
    final verifyServiceEnrollment = serviceMatches && _enrollment == null;
    final canStartDaemon =
        canControl && !daemonRunning && (enrolled || verifyServiceEnrollment);
    final canFinishTrustedSetup =
        canControl && trusted?.centerUrl != null && !enrolled && !authorized;
    final canRestartDaemon =
        canControl &&
        daemonRunning &&
        (authorized ||
            ((enrolled || verifyServiceEnrollment) &&
                _status?['wantRunning'] != false));
    final awaitingAuthorization =
        _status?['state'] == 'WaitingForControl' ||
        _enrollment?.pending == true ||
        (daemonRunning && enrolled && _status?['wantRunning'] != false);
    final daemonState = daemonRunning
        ? 'Running'
        : serviceMatches && _serviceStatus?.state == 'Stopped'
        ? 'Stopped'
        : 'Unavailable';
    final membershipLabel = authorized
        ? 'Joined center'
        : awaitingAuthorization
        ? 'Waiting for center authorization'
        : enrolled
        ? 'Center enrollment saved'
        : verifyServiceEnrollment
        ? 'Verify system service enrollment'
        : trusted == null
        ? 'Not joined to a center'
        : 'Local connection not yet complete';
    final standby = LocalNodeStandby(
      title: membershipLabel,
      message: _enrollment?.pending == true && !daemonRunning
          ? 'Waiting for owner approval. Retry joining after the owner approves this node.'
          : awaitingAuthorization
          ? 'Network data will appear after the center authorizes this node.'
          : enrolled
          ? 'Start acktierd to reconnect using the saved enrollment.'
          : verifyServiceEnrollment
          ? 'Administrator authorization may be needed to check the enrolled system profile.'
          : trusted == null
          ? 'Join a center before starting acktierd or viewing network data.'
          : '',
      daemonState: daemonState,
      centerUrl: _savedCenterUrl,
      signing: trusted,
      onOpenPolicy: trusted == null ? null : _openTrustedPolicy,
      onFinishTrustedSetup: canFinishTrustedSetup ? _finishTrustedSetup : null,
      onJoin:
          trusted == null &&
              !_busy &&
              (_client.targetsLocalDaemon || _status != null)
          ? _showQuickJoinDialog
          : null,
      onStart: canStartDaemon ? _startDaemon : null,
      startLabel: verifyServiceEnrollment
          ? 'Verify enrollment and start'
          : 'Start local daemon',
      onRefresh: _busy ? null : _refreshLocalState,
    );

    final destinations = <AppDestination>[
      AppDestination(
        'Overview',
        Icons.dashboard_outlined,
        Column(
          children: [
            if (_busy) const LinearProgressIndicator(),
            if (_error case final error?)
              Padding(
                padding: const EdgeInsets.fromLTRB(18, 10, 18, 0),
                child: FailureText(error),
              ),
            Expanded(
              child: authorized
                  ? LocalNodeOverview(
                      status: _status,
                      rxSeries: List.unmodifiable(_rxSeries),
                      txSeries: List.unmodifiable(_txSeries),
                      events: _recentOverviewEvents(context),
                      busy: _busy,
                      apiUrl: _client.activeEndpoint,
                      updateLabel: updateLabel,
                      onRefresh: () => unawaited(_refresh()),
                      onApplyExitNode: (exitNode, allowLan) => _runAction(
                        () => _client.setExitNode(
                          exitNode,
                          allowLanAccess: allowLan,
                        ),
                        notice: 'Exit node updated',
                      ),
                      onStartDaemon: _startDaemon,
                      onOpenLogs: () {
                        final idx = trusted != null ? 5 : 4;
                        setState(() => _navIndex = idx);
                      },
                    )
                  : standby,
            ),
          ],
        ),
      ),
      AppDestination(
        'Nodes',
        Icons.devices_outlined,
        authorized
            ? LocalNodePeersTab(
                status: _status,
                mesh: _mesh,
                client: _client,
                onManageNetwork: ownsConnectedNetwork
                    ? _openTrustedPolicy
                    : null,
                updateLabel: updateLabel,
                onRefresh: () => unawaited(_refresh()),
                onSetExitNode: (exitNode) => _runAction(
                  () => _client.setExitNode(exitNode),
                  notice: 'Exit node updated',
                ),
              )
            : standby,
      ),
      if (trusted != null)
        AppDestination(
          'Policy',
          Icons.policy_outlined,
          TrustedAclStudio(
            identity: trusted,
            executable: trusted.daemonExecutable ?? _executable,
            centerUrl: trusted.centerUrl,
            status: authorized && trusted.usesCenter(_savedCenterUrl)
                ? _status
                : null,
            initialPolicy: widget.initialTrustedPolicy,
            visible: _navIndex == 2,
            onConnectCenter: () =>
                unawaited(_openTrustedNode(_savedCenterUrl ?? '')),
          ),
          desktopTitle: 'Policy and ACL',
        ),
      AppDestination(
        'Diagnostics',
        Icons.radar_rounded,
        LocalNodeDiagnosticsTab(
          status: _status,
          client: _client,
          onRefresh: () => unawaited(_refresh()),
        ),
      ),
      AppDestination(
        'Config',
        Icons.tune_rounded,
        LocalNodeConfigTab(
          apiUrl: _endpointSetting,
          activeEndpoint: _client.activeEndpoint,
          isKernelIpc: _client.isKernelIpc,
          streamingActive: _streamingActive,
          serviceStatus: _serviceStatus,
          executable: _executable,
          trustStore: _trustStore,
          trustedDir: _trustedDirInput,
          trustedIdentity: trusted,
          status: _status,
          membershipLabel: membershipLabel,
          daemonState: daemonState,
          centerUrl: _savedCenterUrl,
          canInstallService:
              canControl &&
              enrolled &&
              !daemonRunning &&
              _serviceStatus?.installed == false,
          busy: _busy,
          onApplyDaemonSettings: _applyDaemonSettings,
          onDetectTrustedDir: (dir) =>
              _redetectTrustedNode(explicitDir: dir, notify: true),
          onStartDaemon: canStartDaemon ? _startDaemon : null,
          onRestartDaemon: canRestartDaemon
              ? () => _changeDaemon(DaemonAction.restart)
              : null,
          onServiceAction: _controlOsService,
          onFinishTrustedSetup: canFinishTrustedSetup
              ? _finishTrustedSetup
              : null,
          onJoin:
              !_trustStore.busy &&
                  (_client.targetsLocalDaemon || _status != null)
              ? _joinCenter
              : null,
          onDisconnect: _status?['wantRunning'] == true || authorized
              ? () => _runAction(() async {
                  await _client.down();
                  await _refreshServiceStatus();
                }, notice: 'Node disconnected')
              : null,
          onOpenCenterAdmin: _openCenterAdmin,
          onOpenTrustedNode: (url) => unawaited(_openTrustedNode(url)),
          onOpenTrustedPolicy: _openTrustedPolicy,
        ),
      ),
      AppDestination(
        'Logs',
        Icons.terminal_rounded,
        LocalNodeLogsTab(
          entries: _logs,
          paused: _logsPaused,
          onTogglePause: () => setState(() => _logsPaused = !_logsPaused),
          onClear: () => setState(() {
            _logs.clear();
            _seenDaemonLogKeys.clear();
          }),
        ),
      ),
    ];

    final content = LayoutBuilder(
      builder: (context, constraints) {
        final wideActions = constraints.maxWidth >= 1200;
        return AdaptiveNavigation(
          title: 'AckTier Node',
          connectedHost: authorized ? connectedLabel : null,
          connectionLabel: 'Joined center',
          selectedIndex: _navIndex,
          onSelectedIndexChanged: (i) => setState(() => _navIndex = i),
          actions: [
            if (authorized && trusted == null && wideActions)
              OutlinedButton.icon(
                onPressed: _busy ? null : _showQuickJoinDialog,
                style: compactCockpitButtonStyle(context),
                icon: const Icon(Icons.bolt_rounded, size: 15),
                label: Text(tr(context, 'Quick join')),
              ),
            IconButton(
              onPressed: _busy ? null : _refreshLocalState,
              tooltip: tr(context, 'Refresh'),
              icon: const Icon(Icons.refresh_rounded, size: 20),
            ),
          ],
          destinations: destinations,
        );
      },
    );
    if (!widget.enableTray) return content;
    return DesktopTray(
      canStartDaemon: canStartDaemon,
      canStopDaemon: canControl && daemonRunning,
      canRestartDaemon: canRestartDaemon,
      onDaemonAction: _changeDaemon,
      child: content,
    );
  }
}
