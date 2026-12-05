import 'dart:async';
import 'dart:io';

import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import '../services/daemon_service.dart'
    show DaemonAction, DaemonServiceStatus, SavedEnrollment;
import '../services/enrollment_trust.dart';
import '../services/local_node.dart';
import '../services/local_node_runtime.dart';
import '../services/node_backend.dart';
import 'connection.dart';
import 'desktop_pages.dart';
import 'local_node_enrollment.dart';
import 'local_node_lab_view.dart';
import 'local_node_overview.dart';
import 'local_node_pages.dart';
import 'local_node_peers_view.dart';
import 'local_node_telemetry.dart';
import 'navigation.dart';
import 'shared.dart';
import 'theme.dart';
import 'trusted_acl_studio.dart';
import '../services/transport_listeners.dart';
import 'transport_listeners_panel.dart';

part 'local_node_console_config.dart';

class LocalNodeConsole extends StatefulWidget {
  const LocalNodeConsole({
    super.key,
    required this.client,
    this.runtime,
    this.capabilities = const {NodeCapability.nodes},
    this.endpointLabel = '',
    this.policyBuilder,
    this.configBuilder,
    this.transportListeners,
    this.autoPoll = true,
    this.initialTrustedNode,
    this.initialTrustedPolicy,
    this.detectTrustedOnDisk = false,
    this.showAppearance = false,
    this.frameBuilder,
  });

  final LocalNodeBackend client;
  final LocalNodeRuntime? runtime;
  final Set<NodeCapability> capabilities;
  final String endpointLabel;
  final NodeTabBuilder? policyBuilder;
  final NodeTabBuilder? configBuilder;
  final TransportListenerConfiguration? transportListeners;
  final bool autoPoll;
  final TrustedNodeIdentity? initialTrustedNode;
  final Json? initialTrustedPolicy;
  final bool detectTrustedOnDisk;
  final bool showAppearance;
  final Widget Function(Widget child, DesktopNodeControls controls)?
  frameBuilder;

  @override
  State<LocalNodeConsole> createState() => _LocalNodeConsoleState();
}

class _LocalNodeConsoleState extends State<LocalNodeConsole> {
  late final EnrollmentTrustStore _trustStore;
  final NodeTelemetryBuffer _telemetry = NodeTelemetryBuffer();
  LocalNodeRuntime? get _runtime => widget.runtime;
  LocalNodeBackend get _client => _runtime?.client ?? widget.client;
  String get _executable => _runtime?.executable ?? '';
  String get _endpoint => _runtime?.activeEndpoint ?? widget.endpointLabel;
  bool _has(NodeCapability capability) =>
      widget.capabilities.contains(capability);
  String _trustedDirInput = '';
  TrustedNodeIdentity? _trustedNode;
  DaemonServiceStatus? _serviceStatus;
  SavedEnrollment? _enrollment;
  StreamSubscription<Json>? _watchSub;
  Timer? _reconnectTimer;
  Timer? _fallbackPollTimer;
  Timer? _approvalPollTimer;
  int _watchGeneration = 0;

  Json? _status;
  Json? _mesh;
  Object? _error;
  bool _busy = false;
  Object? _refreshRequest;
  bool get _refreshing => _refreshRequest != null;
  bool _checkingApproval = false;
  bool _autoStartAfterApproval = false;
  bool _streamingActive = false;
  String _tab = 'Overview';
  String _diagnosticsTarget = '';

  @override
  void initState() {
    super.initState();
    _trustStore = EnrollmentTrustStore()..addListener(_trustChanged);
    _trustedNode =
        widget.initialTrustedNode ??
        (widget.detectTrustedOnDisk ? _detectTrustedNode() : null);
    _trustedDirInput = _trustedNode?.directory ?? '';
    if (_runtime case final runtime?) {
      _telemetry.appendLog(
        'INFO',
        'ipc',
        'Connecting via ${runtime.isKernelIpc ? 'Kernel IPC' : 'Loopback HTTP'} ($_endpoint)',
      );
    }

    if (widget.autoPoll) {
      unawaited(_refreshServiceStatus());
      _startLiveWatch();
    } else {
      unawaited(_refresh());
    }
  }

  @override
  void didUpdateWidget(LocalNodeConsole oldWidget) {
    super.didUpdateWidget(oldWidget);
    final backendChanged =
        oldWidget.runtime != widget.runtime ||
        (widget.runtime == null && oldWidget.client != widget.client);
    if (!backendChanged && oldWidget.autoPoll == widget.autoPoll) return;
    _stopLiveWatch();
    _refreshRequest = null;
    if (backendChanged) {
      _clearDaemonStatus();
      _telemetry.clearLogs();
      _enrollment = null;
      _serviceStatus = null;
      _autoStartAfterApproval = false;
      _busy = false;
      _error = null;
      _trustedNode = widget.initialTrustedNode;
      _trustedDirInput = _trustedNode?.directory ?? '';
      _tab = 'Overview';
      _diagnosticsTarget = '';
      _syncApprovalPolling();
    }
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
    _approvalPollTimer?.cancel();
    _trustStore.dispose();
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
      if (_has(NodeCapability.logs) && logs is List) {
        _telemetry.ingestDaemonLogs(logs.whereType<Json>());
      }
      if (st is Json) {
        _telemetry.recordSample(st);
        setState(() {
          _streamingActive = true;
          _status = st;
          _mesh = hasCenterAuthorization(st) && mesh is Json ? mesh : null;
          _error = null;
        });
        _syncApprovalPolling();
      }
      return;
    }

    if (type == 'log' && _has(NodeCapability.logs)) {
      final logItem = event['log'];
      if (logItem is Json) {
        setState(() => _telemetry.ingestDaemonLogs([logItem]));
      }
    }
  }

  Future<void> _refreshServiceStatus() async {
    final runtime = _runtime;
    if (runtime == null) return;
    final client = _client;
    final snapshot = await runtime.inspect();
    if (!mounted || runtime != _runtime || client != _client) return;
    setState(() {
      _serviceStatus = snapshot.service;
      _enrollment = snapshot.enrollment;
    });
    _syncApprovalPolling();
  }

  void _syncApprovalPolling() {
    if (!widget.autoPoll ||
        _enrollment?.pending != true ||
        _status != null ||
        (_savedCenterUrl?.isEmpty ?? true)) {
      _approvalPollTimer?.cancel();
      _approvalPollTimer = null;
      return;
    }
    _approvalPollTimer ??= Timer.periodic(const Duration(seconds: 5), (_) {
      if (!_busy && !_checkingApproval && mounted) {
        unawaited(_silentCheckApproval());
      }
    });
  }

  Future<void> _silentCheckApproval() async {
    final runtime = _runtime;
    final client = _client;
    final server = _savedCenterUrl;
    if (runtime == null ||
        _checkingApproval ||
        _busy ||
        server == null ||
        server.isEmpty ||
        _enrollment?.pending != true) {
      return;
    }
    _checkingApproval = true;
    try {
      await runtime.join({'serverUrl': server});
      if (!mounted || _client != client || _runtime != runtime) return;
      await _refreshServiceStatus();
      if (!mounted || _client != client || _runtime != runtime) return;
      if (_enrollment?.ready == true) {
        setState(() => _error = null);
        showNotice(context, 'Center enrollment confirmed');
        if (_autoStartAfterApproval && _status == null) {
          _autoStartAfterApproval = false;
          await _startDaemon();
        }
      }
    } on AppFailure {
      // Remain in pending state while still awaiting owner approval.
    } catch (_) {
    } finally {
      _checkingApproval = false;
    }
  }

  String? get _savedCenterUrl => [
    _status?['serverUrl'],
    _enrollment?.serverUrl,
  ].whereType<String>().where((value) => value.isNotEmpty).firstOrNull;

  String? get _localNodeKey => [
    _status?['selfNodeKey'],
    _enrollment?.nodeKey,
  ].whereType<String>().where((value) => value.isNotEmpty).firstOrNull;

  TrustedNodeIdentity? _detectTrustedNode({String? explicitDir}) =>
      _runtime?.detectTrustedNode(explicitDir: explicitDir);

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
    final request = _refreshRequest = Object();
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
      _telemetry.recordSample(status);
      setState(() {
        _status = status;
        _mesh = mesh;
        _error = null;
      });
      _syncApprovalPolling();
      if (!_streamingActive && _has(NodeCapability.logs)) {
        try {
          final logs = await client.logs();
          if (mounted &&
              generation == _watchGeneration &&
              _has(NodeCapability.logs)) {
            setState(() => _telemetry.ingestDaemonLogs(logs));
          }
        } catch (_) {
          // A host may provide status even when its log source is unavailable.
        }
      }
    } catch (error) {
      if (!mounted || generation != _watchGeneration) return;
      _handleStatusFailure(error);
    } finally {
      if (_refreshRequest == request) _refreshRequest = null;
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
    _telemetry.resetTelemetry();
  }

  Future<bool> _runAction(
    Future<void> Function() task, {
    String? notice,
    bool notifyFailure = false,
  }) async {
    if (_busy) return false;
    final client = _client;
    final runtime = _runtime;
    bool isCurrent() => mounted && _client == client && _runtime == runtime;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await task();
      if (!isCurrent()) return false;
      if (notice != null) {
        _telemetry.appendLog('INFO', 'action', notice);
        if (mounted) showNotice(context, notice);
      }
      await _refresh(silent: true);
      return true;
    } catch (error) {
      if (!isCurrent()) return false;
      _telemetry.appendLog('ERR', 'action', '$error');
      if (mounted) {
        setState(() => _error = error);
        if (notifyFailure) showNotice(context, describeFailure(context, error));
      }
      return false;
    } finally {
      if (isCurrent()) setState(() => _busy = false);
    }
  }

  Future<void> _startDaemon() async {
    await _changeDaemon(DaemonAction.start);
  }

  Future<bool> _changeDaemon(DaemonAction action) => _runAction(
    () async {
      _stopLiveWatch();
      try {
        final runtime = _runtime;
        if (runtime == null) throw const AppFailure('daemon_local_only');
        await runtime.change(action);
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
        try {
          await _runtime?.controlService(action);
        } finally {
          await _refreshServiceStatus();
          if (widget.autoPoll && mounted) _startLiveWatch();
        }
      },
      notice: notice,
      notifyFailure: true,
    );
  }

  Future<void> _showQuickJoinDialog() async {
    final runtime = _runtime;
    if (runtime == null) return;
    final signing = _trustedNode;
    final server = _savedCenterUrl ?? signing?.centerUrl;
    final daemonOffline = _status == null && runtime.targetsLocalDaemon;
    final body = await showDialog<Json>(
      context: context,
      builder: (context) => LocalNodeJoinDialog(
        serverUrl: server ?? '',
        useSigningCenter: signing?.usesCenter(server) == true,
        hostname: '${_status?['selfName'] ?? _enrollment?.hostname ?? ''}',
        executable: _executable,
        trustStore: _trustStore,
        offerAutoStart: daemonOffline,
      ),
    );
    if (body == null || !mounted || _runtime != runtime) return;
    final wantAutoStart = body['autoStart'] == true;
    final request = Map<String, dynamic>.of(body)..remove('autoStart');
    _autoStartAfterApproval = wantAutoStart;
    final ok = await _joinCenter(request);
    if (ok &&
        wantAutoStart &&
        mounted &&
        _status == null &&
        _enrollment?.ready == true) {
      _autoStartAfterApproval = false;
      await _startDaemon();
    }
  }

  Future<bool> _joinCenter(Json body) => _runAction(
    () async {
      try {
        if (_trustStore.busy) {
          throw const AppFailure('enrollment_trust_busy');
        }
        final trust = _trustStore.documentForJoin(
          body['serverUrl'] as String?,
          _trustedNode,
        );
        await _runtime!.join({...body, 'enrollmentTrust': ?trust});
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

  Future<void> _checkPendingApprovalNow() async {
    final server = _savedCenterUrl;
    if (server == null || server.isEmpty) return;
    final ok = await _joinCenter({'serverUrl': server});
    if (ok &&
        _autoStartAfterApproval &&
        mounted &&
        _status == null &&
        _enrollment?.ready == true) {
      _autoStartAfterApproval = false;
      await _startDaemon();
    }
  }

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
      _tab = 'Overview';
    });
    try {
      _runtime?.saveTrustedNode(identity);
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
          await _runtime?.finishTrustedSetup(signing);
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

  void _openTrustedPolicy() => setState(() => _tab = 'Policy');

  void _applyDaemonSettings(String apiUrl, String executable) {
    final runtime = _runtime;
    if (runtime == null) return;
    runtime.configure(apiUrl, executable);
    _stopLiveWatch();
    setState(() {
      _clearDaemonStatus();
      _telemetry.clearLogs();
      _enrollment = null;
      _serviceStatus = null;
      _refreshRequest = null;
      _autoStartAfterApproval = false;
      _busy = false;
    });
    if (widget.autoPoll) {
      unawaited(_refreshServiceStatus());
      _startLiveWatch();
    }
    unawaited(_refresh());
  }

  @override
  Widget build(BuildContext context) {
    final runtime = _runtime;
    final authorized = hasCenterAuthorization(_status);
    final authorizedStatus = authorized ? _status : null;
    final connectedLabel = [
      _status?['ipv4'],
      _status?['ipv6'],
      _status?['selfName'],
    ].whereType<String>().where((value) => value.isNotEmpty).firstOrNull;
    final virtualIpv4 = authorized ? (_status?['ipv4'] as String? ?? '') : '';
    final trusted = _trustedNode;
    final ownsConnectedNetwork =
        authorized &&
        trusted?.usesCenter(_status?['serverUrl'] as String?) == true;
    final updateLabel = _streamingActive
        ? 'Live'
        : _fallbackPollTimer != null
        ? 'Auto refresh'
        : null;
    final serviceMatches = runtime?.matchesService(_serviceStatus) == true;
    final daemonRunning =
        _status != null || (serviceMatches && _serviceStatus?.running == true);
    final canControl = !_busy && runtime?.targetsLocalDaemon == true;
    final enrolled = _enrollment?.ready == true;
    final pendingApproval = _enrollment?.pending == true && !authorized;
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
      message: runtime == null
          ? 'Network data will appear after the center authorizes this node.'
          : _enrollment?.pending == true && !daemonRunning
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
      nodeKey: _localNodeKey,
      pendingApproval: pendingApproval,
      enrolled: enrolled,
      autoChecking: _approvalPollTimer != null,
      signing: trusted,
      onOpenPolicy:
          widget.policyBuilder != null || (trusted != null && runtime != null)
          ? _openTrustedPolicy
          : null,
      onFinishTrustedSetup: canFinishTrustedSetup ? _finishTrustedSetup : null,
      onCheckApproval:
          pendingApproval && !_busy && (_savedCenterUrl?.isNotEmpty ?? false)
          ? _checkPendingApprovalNow
          : null,
      onJoin:
          runtime != null &&
              trusted == null &&
              !_busy &&
              (runtime.targetsLocalDaemon || _status != null)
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
                      rxSeries: List.unmodifiable(_telemetry.rxSeries),
                      txSeries: List.unmodifiable(_telemetry.txSeries),
                      events: _telemetry.recentOverviewEvents(),
                      busy: _busy,
                      apiUrl: _endpoint,
                      updateLabel: updateLabel,
                      onRefresh: () => unawaited(_refresh()),
                      onApplyExitNode: !_has(NodeCapability.exitNode)
                          ? null
                          : (exitNode, allowLan, bypass) => _runAction(
                              () => _client.setExitNode(
                                exitNode,
                                allowLanAccess: allowLan,
                                exitBypass: bypass,
                              ),
                              notice: 'Exit node updated',
                            ),
                      onStartDaemon: runtime == null ? null : _startDaemon,
                      onPing: _has(NodeCapability.ping) ? _client.ping : null,
                      onOpenDiagnostics:
                          supportsNodeDiagnostics(widget.capabilities)
                          ? (target) => setState(() {
                              _diagnosticsTarget = target;
                              _tab = 'Diagnostics';
                            })
                          : null,
                      onPeerTransport: !_has(NodeCapability.peerTransport)
                          ? null
                          : (peer, protocol) => _runAction(
                              () => _client.setPeerTransport(peer, protocol),
                            ),
                      onOpenLogs: !_has(NodeCapability.logs)
                          ? null
                          : () => setState(() => _tab = 'Logs'),
                    )
                  : standby,
            ),
          ],
        ),
      ),
      if (_has(NodeCapability.nodes))
        AppDestination(
          'Nodes',
          Icons.devices_outlined,
          authorized
              ? LocalNodePeersTab(
                  status: _status,
                  mesh: _mesh,
                  client: _client,
                  capabilities: widget.capabilities,
                  onManageNetwork:
                      widget.policyBuilder != null || ownsConnectedNetwork
                      ? _openTrustedPolicy
                      : null,
                  updateLabel: updateLabel,
                  onRefresh: () => unawaited(_refresh()),
                  onSetExitNode: !_has(NodeCapability.exitNode)
                      ? null
                      : (exitNode) => _runAction(
                          () => _client.setExitNode(exitNode),
                          notice: 'Exit node updated',
                        ),
                )
              : standby,
        ),
      if (widget.policyBuilder case final builder?)
        AppDestination(
          'Policy',
          Icons.policy_outlined,
          Builder(builder: (context) => builder(context, authorizedStatus)),
          desktopTitle: 'Policy and ACL',
        )
      else if (runtime != null && trusted != null)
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
            visible: _tab == 'Policy',
            onConnectCenter: () =>
                unawaited(_openTrustedNode(_savedCenterUrl ?? '')),
          ),
          desktopTitle: 'Policy and ACL',
        ),
      if (supportsNodeDiagnostics(widget.capabilities))
        AppDestination(
          'Diagnostics',
          Icons.radar_rounded,
          LocalNodeDiagnosticsTab(
            initialTarget: _diagnosticsTarget,
            status: _status,
            client: _client,
            capabilities: widget.capabilities,
            onRefresh: () => unawaited(_refresh()),
          ),
        ),
      if (widget.configBuilder case final builder?)
        AppDestination(
          'Config',
          Icons.tune_rounded,
          Builder(builder: (context) => builder(context, authorizedStatus)),
        )
      else if (runtime != null)
        AppDestination(
          'Config',
          Icons.tune_rounded,
          LocalNodeConfigTab(
            transportListeners: widget.transportListeners,
            apiUrl: runtime.endpointSetting,
            activeEndpoint: _endpoint,
            isKernelIpc: runtime.isKernelIpc,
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
            nodeKey: _localNodeKey,
            pendingApproval: pendingApproval,
            canInstallService:
                canControl && enrolled && _serviceStatus?.installed == false,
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
                    (runtime.targetsLocalDaemon || _status != null)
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
        )
      else if (widget.transportListeners case final listeners?)
        _transportConfigDestination(listeners, _status),
      if (_has(NodeCapability.logs))
        AppDestination(
          'Logs',
          Icons.terminal_rounded,
          LocalNodeLogsTab(
            entries: _telemetry.logs,
            paused: _telemetry.paused,
            onTogglePause: () =>
                setState(() => _telemetry.paused = !_telemetry.paused),
            onClear: () => setState(_telemetry.clearLogs),
          ),
        ),
    ];

    final canQuickJoin = runtime != null && authorized && trusted == null;
    final content = LayoutBuilder(
      builder: (context, constraints) => AdaptiveNavigation(
        title: 'AckTier Node',
        connectedHost: authorized ? connectedLabel : null,
        nodeWorkbench: true,
        showAppearance: widget.showAppearance,
        selectedIndex: destinations.indexWhere(
          (destination) => destination.title == _tab,
        ),
        onSelectedIndexChanged: (i) =>
            setState(() => _tab = destinations[i].title),
        actions: [
          if (canQuickJoin && constraints.maxWidth >= 1200)
            OutlinedButton(
              onPressed: _busy ? null : _showQuickJoinDialog,
              style: compactCockpitButtonStyle(context),
              child: Text(tr(context, 'Quick join')),
            ),
          IconButton(
            onPressed: _busy ? null : _refreshLocalState,
            tooltip: tr(context, 'Refresh'),
            icon: const Icon(Icons.refresh_rounded, size: 20),
          ),
        ],
        destinations: destinations,
      ),
    );
    return widget.frameBuilder?.call(content, (
          canStart: canStartDaemon,
          canStop: canControl && daemonRunning,
          canRestart: canRestartDaemon,
          summary: membershipLabel,
          virtualIp: virtualIpv4.isEmpty ? null : virtualIpv4,
          onAction: _changeDaemon,
        )) ??
        content;
  }
}
