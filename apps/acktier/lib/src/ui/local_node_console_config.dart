part of 'local_node_console.dart';

typedef NodeTabBuilder = Widget Function(BuildContext context, Json? status);
typedef DesktopNodeControls = ({
  bool canStart,
  bool canStop,
  bool canRestart,
  String summary,
  String? virtualIp,
  Future<bool> Function(DaemonAction) onAction,
});

AppDestination _transportConfigDestination(
  TransportListenerConfiguration? configuration,
  Json? status, {
  LocalNodeBackend? p2pBackend,
  LocalNodeBackend? exitBackend,
  bool busy = false,
  VoidCallback? onP2pChanged,
  Future<Json?> Function(Json body)? onSetExitUpstream,
  Future<Json?> Function()? onRotateExitUpstream,
}) => AppDestination(
  'Config',
  Icons.tune_rounded,
  AppPage(
    children: [
      if (configuration != null)
        TransportListenersPanel(configuration: configuration, status: status),
      if (p2pBackend != null)
        DecentralizedMeshCard(
          backend: p2pBackend,
          status: status,
          initialHostname: '${status?['selfName'] ?? ''}'.trim(),
          busy: busy,
          onStatusChanged: onP2pChanged,
        ),
      if (onSetExitUpstream != null)
        ExitUpstreamCard(
          status: exitUpstreamInfo(status),
          busy: busy,
          onApply: onSetExitUpstream,
          onRotate: onRotateExitUpstream,
        ),
      if(exitBackend!=null) ExitPublicationEditor(backend:exitBackend),
    ],
  ),
);

extension _LocalNodeConsoleEnrollment on _LocalNodeConsoleState {
  AppDestination _buildConfigDestination({
    required LocalNodeRuntime runtime,
    required TrustedNodeIdentity? trusted,
    required String membershipLabel,
    required String daemonState,
    required bool pendingApproval,
    required bool authorized,
    required bool canControl,
    required bool enrolled,
    required bool canStartDaemon,
    required bool canRestartDaemon,
    required bool canFinishTrustedSetup,
  }) {
    final canConfigureExitUpstream =
        _has(NodeCapability.exitNode) && _status != null;
    return AppDestination(
      'Config',
      Icons.tune_rounded,
      LocalNodeConfigTab(
        transportListeners: widget.transportListeners,
        nodeConfig: runtime is DesktopConfigRuntime
            ? (runtime as DesktopConfigRuntime).nodeConfig
            : const DesktopNodeConfig(),
        appliedStartupConfig: _appliedStartupConfig,
        liveApplyListeners: _status != null,
        apiUrl: runtime.endpointSetting,
        activeEndpoint: _endpoint,
        isKernelIpc: runtime.isKernelIpc,
        streamingActive: _streamingActive,
        serviceStatus: _serviceStatus,
        executable: _executable,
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
        onNodeConfigChanged: runtime is DesktopConfigRuntime
            ? (cfg) => _updateState(
                () => (runtime as DesktopConfigRuntime).saveNodeConfig(cfg),
              )
            : null,
        onSaveNodeConfig: runtime is DesktopConfigRuntime
            ? (cfg) => _saveNodeConfig(cfg, canRestartDaemon: canRestartDaemon)
            : null,
        onTransportListenersSaved: _status != null
            ? () async {
                await _refresh(silent: true);
                return false;
              }
            : null,
        onDeleteEnrollment: runtime is DesktopConfigRuntime
            ? _deleteEnrollment
            : null,
        onDetectTrustedDir: (dir) =>
            _redetectTrustedNode(explicitDir: dir, notify: true),
        onStartDaemon: canStartDaemon ? _startDaemon : null,
        onRestartDaemon: canRestartDaemon
            ? () => unawaited(_restartDaemonWithExitGuard())
            : null,
        onServiceAction: _controlOsService,
        onFinishTrustedSetup: canFinishTrustedSetup
            ? _finishTrustedSetup
            : null,
        onJoin: (runtime.targetsLocalDaemon || _status != null)
            ? _joinFromConfig
            : null,
        onDisconnect: _status?['wantRunning'] == true || authorized
            ? () => unawaited(_disconnectWithExitGuard())
            : null,
        onOpenTrustedNode: (url) => unawaited(_openTrustedNode(url)),
        onOpenTrustedPolicy: _openTrustedPolicy,
        p2pBackend: _has(NodeCapability.decentralized) ? _client : null,
        onP2pChanged: _refreshLocalState,
        onSetExitUpstream: canConfigureExitUpstream ? _setExitUpstream : null,
        exitBackend: canConfigureExitUpstream ? _client : null,
        showExitInfo: widget.showExitInfo,
        showExitControls: _has(NodeCapability.exitNode),
        onRotateExitUpstream: canConfigureExitUpstream
            ? _rotateExitUpstream
            : null,
      ),
    );
  }

  Future<Json> _setExitUpstream(Json body) async {
    final client = _client;
    final updated = await client.setExitUpstream(body);
    if (mounted && _client == client) {
      _updateState(() {
        if (_status != null) {
          _status = {..._status!, 'exitUpstream': updated};
        }
      });
      unawaited(_refresh(silent: true));
    }
    return updated;
  }

  Future<Json> _rotateExitUpstream() async {
    final client = _client;
    final updated = await client.rotateExitUpstream();
    if (mounted && _client == client) {
      _updateState(() {
        if (_status != null) {
          _status = {..._status!, 'exitUpstream': updated};
        }
      });
      unawaited(_refresh(silent: true));
    }
    return updated;
  }

  DesktopNodeConfig get _nodeConfig => _runtime is DesktopConfigRuntime
      ? (_runtime as DesktopConfigRuntime).nodeConfig
      : const DesktopNodeConfig();

  bool _savedAutoStart() => _nodeConfig.autoStartAfterApproval;

  void _setAutoStartAfterApproval(bool value) {
    _autoStartAfterApproval = value;
    if (_runtime case final DesktopConfigRuntime configRuntime
        when configRuntime.nodeConfig.autoStartAfterApproval != value) {
      configRuntime.saveNodeConfig(
        configRuntime.nodeConfig.copyWith(autoStartAfterApproval: value),
      );
    }
  }

  Future<void> _showQuickJoinDialog() async {
    final runtime = _runtime;
    if (runtime == null) return;
    final signing = _trustedNode;
    final cfg = _nodeConfig;
    final server = _savedCenterUrl ?? signing?.centerUrl;
    final initialHostname =
        [
          _status?['selfName'],
          _enrollment?.hostname,
          cfg.hostname,
        ].whereType<String>().where((v) => v.trim().isNotEmpty).firstOrNull ??
        '';
    final body = await showDialog<Json>(
      context: context,
      builder: (context) => LocalNodeJoinDialog(
        serverUrl: server ?? '',
        useSigningCenter: signing?.usesCenter(server) == true,
        hostname: initialHostname,
        allowInsecureHttp: cfg.allowInsecureHttp,
        onOpenConfig: () => _updateState(() => _tab = 'Config'),
      ),
    );
    if (body == null || !mounted || _runtime != runtime) return;
    final autoStart = _status == null && runtime.targetsLocalDaemon;
    await _submitJoin(body, autoStart: autoStart);
  }

  Future<void> _joinFromConfig(Json body) {
    final daemonOffline =
        _status == null && _runtime?.targetsLocalDaemon == true;
    return _submitJoin(body, autoStart: daemonOffline);
  }

  Future<void> _submitJoin(Json request, {required bool autoStart}) async {
    _setAutoStartAfterApproval(autoStart);
    _autoStartAttempted = false;
    _startupApprovalChecked = true;
    final ok = await _joinCenter(request);
    if (ok &&
        autoStart &&
        mounted &&
        _status == null &&
        _enrollment?.ready == true) {
      await _autoStartDaemon();
    }
  }

  Future<bool> _joinCenter(Json body) async {
    var pending = false;
    final cfg = _nodeConfig;
    final allowHttp =
        body['allowInsecureHttp'] == true || cfg.allowInsecureHttp;
    final serverUrl = '${body['serverUrl'] ?? ''}'.trim();
    if (!allowHttp && isNonLoopbackPlainHttpUrl(serverUrl)) {
      if (mounted) {
        showNotice(
          context,
          'Plaintext HTTP requires enabling "Allow plaintext HTTP (lab only)" in Config.',
        );
      }
      return false;
    }
    final routes = splitAdvertisedRoutes(
      cfg.advertisedRoutes,
      showExitInfo: widget.showExitInfo,
    ).toList();
    final merged = <String, dynamic>{
      if (routes.isNotEmpty) 'advertisedRoutes': routes,
      'relayMode': cfg.relayMode,
      'canRelay': cfg.canRelay,
      if (cfg.maxRelayMbps > 0) 'maxRelayMbps': cfg.maxRelayMbps,
      ...body,
      'trustOnFirstUse': true,
      if (allowHttp) 'allowInsecureHttp': true,
    };
    final ok = await _runAction(() async {
      try {
        await _runtime!.join(merged);
      } on AppFailure catch (error) {
        if (error.code == 'daemon_enrollment_pending' ||
            error.detail?.contains('waiting for owner approval') == true) {
          pending = true;
          return;
        }
        rethrow;
      } finally {
        await _refreshServiceStatus();
      }
    }, notifyFailure: true);
    if (ok && mounted) {
      showNotice(
        context,
        pending ? 'Waiting for approval' : 'Center enrollment confirmed',
      );
    }
    return ok && !pending;
  }

  Future<void> _deleteEnrollment() async {
    final runtime = _runtime;
    if (runtime is! DesktopConfigRuntime) return;
    final configRuntime = runtime as DesktopConfigRuntime;
    await _runAction(
      () async {
        _stopLiveWatch();
        try {
          await configRuntime.deleteEnrollment(trusted: _trustedNode);
          if (mounted) {
            _updateState(() {
              _trustedNode = null;
              _enrollment = null;
              _clearDaemonStatus();
              _telemetry.clearLogs();
              _setAutoStartAfterApproval(false);
              if (_tab == 'Policy') _tab = 'Overview';
            });
          }
        } finally {
          if (mounted && _runtime == runtime) {
            await _refreshServiceStatus();
            if (widget.autoPoll && mounted) _startLiveWatch();
          }
        }
      },
      notice: 'Local mesh config deleted',
      notifyFailure: true,
    );
  }

  void _applyDaemonSettings(String apiUrl, String executable) {
    final runtime = _runtime;
    if (runtime == null) return;
    runtime.configure(apiUrl, executable);
    _stopLiveWatch();
    _updateState(() {
      _clearDaemonStatus();
      _telemetry.clearLogs();
      _enrollment = null;
      _serviceStatus = null;
      _refreshRequest = null;
      _setAutoStartAfterApproval(false);
      _busy = false;
    });
    if (widget.autoPoll) {
      unawaited(_refreshServiceStatus());
      _startLiveWatch();
    }
    unawaited(_refresh());
  }

  bool _requiresSystemServiceInstall() {
    final runtime = _runtime;
    return runtime is DesktopSystemRoutingRuntime &&
        runtime!.targetsLocalDaemon &&
        _serviceStatus?.installed != true &&
        _nodeConfig.tunMode != 'memory';
  }

  Future<bool> _startDaemon() => _requiresSystemServiceInstall()
      ? _installSystemService()
      : _changeDaemon(DaemonAction.start);

  Future<bool> _installSystemService() async {
    final runtime = _runtime;
    if (runtime is! DesktopSystemRoutingRuntime) return false;
    final routing = runtime as DesktopSystemRoutingRuntime;
    Object? authError;
    final ok = await _runAction(() async {
      _stopLiveWatch();
      try {
        await routing.enableSystemRouting();
        if (mounted) _updateState(_clearDaemonStatus);
      } catch (error) {
        if (isSystemServiceAuthorizationError(error)) {
          authError = error;
        }
        rethrow;
      } finally {
        await _refreshServiceStatus();
        if (widget.autoPoll && mounted) _startLiveWatch();
      }
    }, notifyFailure: false);
    if (!mounted || _runtime != runtime) return false;
    if (ok) {
      _appliedStartupConfig = _nodeConfig;
      showNotice(
        context,
        'System service installed and started with system TUN.',
      );
      return true;
    }
    if (authError != null) {
      final retry = await showSystemServiceRequiredDialog(
        context,
        showExitInfo: widget.showExitInfo,
      );
      if (retry && mounted && _runtime == runtime) {
        return _installSystemService();
      }
      return false;
    }
    if (_error case final error?) {
      showNotice(context, describeFailure(context, error));
    }
    return false;
  }

  Future<void> _controlOsService(String action, String notice) async {
    if (action == 'install' && _runtime is DesktopSystemRoutingRuntime) {
      await _installSystemService();
      return;
    }
    return _controlOsServiceInner(action, notice);
  }

  Future<void> _changeExitProtection(
    ExitProtectionLevel level, {
    String? expectedExitNode,
  }) async {
    if (!_has(NodeCapability.exitNode)) return;
    final client = _client;
    final runtime = _runtime;
    final activeExit = '${_status?['exitNode'] ?? ''}'.trim();
    if (level == ExitProtectionLevel.strictNoFallback) {
      if (activeExit.isEmpty ||
          (expectedExitNode != null && activeExit != expectedExitNode.trim())) {
        if (mounted) {
          showNotice(
            context,
            'The global exit node changed while confirming; exit protection was not enabled.',
          );
        }
        return;
      }
    }
    var inactive = false;
    final ok = await _runAction(() async {
      try {
        await client.setExitProtection(
          expectedExitNode ?? activeExit,
          blockDirectBypass: level.blockDirectBypass,
          exitNoFallback: level.exitNoFallback,
        );
        final applied = await client.status();
        if ((applied['exitNode'] ?? '') != activeExit ||
            (applied['blockDirectBypass'] == true) != level.blockDirectBypass ||
            (applied['exitNoFallback'] == true) != level.exitNoFallback) {
          throw const AppFailure('local_api_error', 'Exit protection update could not be confirmed.');
        }
        inactive = level != ExitProtectionLevel.off && applied['exitSystemRoutes'] != true;
      } catch (_) {
        if (mounted && _client == client) await _refresh(silent: true);
        rethrow;
      }
    }, notifyFailure: true);
    if (!ok || !mounted || _client != client || _runtime != runtime) return;
    if (!_has(NodeCapability.exitNode)) return;
    showNotice(context, inactive
        ? 'Exit protection saved; system exit routes are inactive.'
        : 'Exit protection updated');
  }

  Future<bool?> _saveNodeConfig(
    DesktopNodeConfig cfg, {
    required bool canRestartDaemon,
  }) async {
    final runtime = _runtime;
    if (runtime is DesktopConfigRuntime) {
      _updateState(
        () => (runtime as DesktopConfigRuntime).saveNodeConfig(cfg),
      );
    }
    if (_status != null) {
      final hotOk = await _runAction(
        () => _client.updateRuntimeConfig(cfg.toRuntimeConfigUpdate()),
        notifyFailure: true,
      );
      if (!hotOk || !mounted) return null;
    }
    final needsRestart =
        canRestartDaemon &&
        cfg.requiresDaemonRestart(_appliedStartupConfig);
    if (!needsRestart) return false;
    final restarted = await _restartDaemonWithExitGuard(applySettings: true);
    return restarted ? true : null;
  }

  Future<bool> _restartDaemonWithExitGuard({bool applySettings = false}) async {
    final activeExit = '${_status?['exitNode'] ?? ''}'.trim();
    if (_has(NodeCapability.exitNode) && activeExit.isNotEmpty) {
      final confirmed = await showActiveExitRestartDialog(context, activeExit);
      if (!confirmed || !mounted) return false;
    }
    return _changeDaemon(DaemonAction.restart, applySettings: applySettings);
  }

  Future<bool> _stopDaemonWithExitGuard() async {
    final activeExit = '${_status?['exitNode'] ?? ''}'.trim();
    if (_has(NodeCapability.exitNode) && activeExit.isNotEmpty) {
      final confirmed = await showActiveExitDisruptionDialog(
        context,
        activeExit,
        title: 'Stop daemon while exit node is active?',
        confirmLabel: 'Stop anyway',
        icon: Icons.stop_circle_outlined,
      );
      if (!confirmed || !mounted) return false;
    }
    return _changeDaemon(DaemonAction.stop);
  }

  Future<void> _disconnectWithExitGuard() async {
    final activeExit = '${_status?['exitNode'] ?? ''}'.trim();
    if (_has(NodeCapability.exitNode) && activeExit.isNotEmpty) {
      final confirmed = await showActiveExitDisruptionDialog(
        context,
        activeExit,
        title: 'Disconnect while exit node is active?',
        confirmLabel: 'Disconnect anyway',
        icon: Icons.power_settings_new_rounded,
      );
      if (!confirmed || !mounted) return;
    }
    await _runAction(() async {
      await _client.down();
      await _refreshServiceStatus();
    }, notice: 'Node disconnected');
  }

  Future<void> _controlOsServiceInner(String action, String notice) async {
    if (action == 'uninstall' && _has(NodeCapability.exitNode)) {
      final activeExit = '${_status?['exitNode'] ?? ''}'.trim();
      if (activeExit.isNotEmpty) {
        final confirmed = await showActiveExitDisruptionDialog(
          context,
          activeExit,
          title: 'Uninstall service while exit node is active?',
          confirmLabel: 'Uninstall anyway',
          icon: Icons.delete_outline_rounded,
        );
        if (!confirmed || !mounted) return;
      }
    }
    await _runAction(
      () async {
        _stopLiveWatch();
        try {
          await _runtime?.controlService(action);
          if (action == 'uninstall' && mounted) {
            _autoStartAttempted = true;
            _setAutoStartAfterApproval(true);
            _updateState(_clearDaemonStatus);
          }
        } finally {
          await _refreshServiceStatus();
          if (widget.autoPoll && mounted) _startLiveWatch();
        }
      },
      notice: notice,
      notifyFailure: true,
    );
  }

  Future<void> _applyExitNode(
    String? target, {
    bool settingsOnly = false,
    bool? allowLan,
    List<String>? bypass,
    List<String>? bypassDomains,
    List<String>? bypassDns,
  }) async {
    if (!_has(NodeCapability.exitNode)) return;
    final client = _client;
    final runtime = _runtime;
    final exitNode = target ?? '${_status?['exitNode'] ?? ''}';
    final retryKey = target != null ? null : _status?['exitNodePublicKey'];
    final clearingExit = exitNode.trim().isEmpty;
    if (!settingsOnly && !clearingExit && isSelfExitNodeStatus(_status)) {
      await showSelfExitConflictDialog(
        context,
        attemptedExitNode: exitNode.trim(),
      );
      return;
    }
    final wantsSystemExit = !settingsOnly && !clearingExit && runtime != null;
    final routing = runtime is DesktopSystemRoutingRuntime
        ? runtime as DesktopSystemRoutingRuntime
        : null;
    Json? appliedStatus;
    var conflictDetected = false;
    final ok = await _runAction(() async {
      if (wantsSystemExit && !hasSystemTun(await client.status())) {
        if (!mounted || !_has(NodeCapability.exitNode)) return;
        if (routing == null || !runtime.targetsLocalDaemon) {
          throw const AppFailure('daemon_exit_routes_inactive');
        }
        _stopLiveWatch();
        try {
          await routing.enableSystemRouting();
        } finally {
          await _refreshServiceStatus();
          if (mounted && widget.autoPoll) _startLiveWatch();
        }
      }
      if (!mounted || _client != client || _runtime != runtime) return;
      if (!_has(NodeCapability.exitNode)) return;
      try {
        await client.setExitNode(
          target,
          allowLanAccess: allowLan,
          exitNoFallback: target != null && clearingExit ? false : null,
          exitBypass: bypass,
          exitBypassDomains: bypassDomains,
          exitBypassDns: bypassDns,
        );
      } on AppFailure catch (error) {
        if (!clearingExit && error.code == 'local_conflict') {
          conflictDetected = true;
          return;
        }
        rethrow;
      }
      if (runtime != null && !settingsOnly) {
        appliedStatus = await client.status();
        final sameExit = retryKey != null
            ? (appliedStatus?['exitNodePublicKey'] == retryKey)
            : (appliedStatus?['exitNode'] ?? '') == exitNode;
        if (!sameExit ||
            (appliedStatus?['exitSystemRoutes'] == true) != wantsSystemExit) {
          if (mounted) _updateState(() => _status = appliedStatus);
          throw const AppFailure('daemon_exit_routes_inactive');
        }
      }
    }, notifyFailure: true);
    if (!ok || !mounted || _client != client || _runtime != runtime) return;
    if (!_has(NodeCapability.exitNode)) return;
    if (conflictDetected) {
      await showSelfExitConflictDialog(
        context,
        attemptedExitNode: exitNode.trim(),
      );
      return;
    }
    final warning = settingsOnly
        ? ''
        : '${(appliedStatus ?? _status)?['exitNodeWarning'] ?? ''}'.trim();
    showNotice(context, warning.isNotEmpty ? warning : 'Exit node updated');
  }
}
