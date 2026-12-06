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
  bool busy = false,
  VoidCallback? onP2pChanged,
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
    ],
  ),
);

extension _LocalNodeConsoleEnrollment on _LocalNodeConsoleState {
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
    final routes = cfg.advertisedRoutes
        .split(RegExp(r'[,;\n]+'))
        .map((s) => s.trim())
        .where((s) => s.isNotEmpty)
        .toList();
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
      final retry = await showSystemServiceRequiredDialog(context);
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

  void _clearSavedExitNoFallback() {
    final runtime = _runtime;
    if (runtime is DesktopConfigRuntime && _nodeConfig.exitNoFallback) {
      _updateState(
        () => (runtime as DesktopConfigRuntime).saveNodeConfig(
          _nodeConfig.copyWith(exitNoFallback: false),
        ),
      );
    }
  }

  Future<void> _toggleBlockDirectBypass(bool value) async {
    final client = _client;
    final runtime = _runtime;
    await _runAction(
      () async {
        await client.updateRuntimeConfig({'blockDirectBypass': value});
        if (mounted &&
            _runtime == runtime &&
            _client == client &&
            runtime is DesktopConfigRuntime) {
          (runtime as DesktopConfigRuntime).saveNodeConfig(
            _nodeConfig.copyWith(blockDirectBypass: value),
          );
        }
      },
      notice: 'Direct bypass blocking updated',
      notifyFailure: true,
    );
  }

  Future<bool> _toggleExitNoFallback(bool value) async {
    final activeExit = '${_status?['exitNode'] ?? ''}'.trim();
    if (value && activeExit.isEmpty) return false;
    final client = _client;
    final runtime = _runtime;
    final ok = await _runAction(() async {
      await client.updateRuntimeConfig({'exitNoFallback': value});
    }, notifyFailure: true);
    if (!ok || !mounted || _client != client) return false;
    if (runtime is DesktopConfigRuntime) {
      _updateState(
        () => (runtime as DesktopConfigRuntime).saveNodeConfig(
          _nodeConfig.copyWith(exitNoFallback: value),
        ),
      );
    }
    showNotice(
      context,
      value
          ? 'Block fallback to direct Internet enabled'
          : 'Block fallback to direct Internet disabled',
    );
    return true;
  }

  Future<bool?> _saveNodeConfig(
    DesktopNodeConfig cfg, {
    required bool canRestartDaemon,
  }) async {
    final activeExit = '${_status?['exitNode'] ?? ''}'.trim();
    final hasExitNode = activeExit.isNotEmpty;
    final effectiveCfg = !hasExitNode && cfg.exitNoFallback
        ? cfg.copyWith(exitNoFallback: false)
        : cfg;
    final runtime = _runtime;
    if (runtime is DesktopConfigRuntime) {
      _updateState(
        () => (runtime as DesktopConfigRuntime).saveNodeConfig(effectiveCfg),
      );
    }
    if (_status != null) {
      final hotOk = await _runAction(
        () => _client.updateRuntimeConfig(
          effectiveCfg.toRuntimeConfigUpdate(hasExitNode: hasExitNode),
        ),
        notifyFailure: true,
      );
      if (!hotOk || !mounted) return null;
    }
    final needsRestart =
        canRestartDaemon &&
        effectiveCfg.requiresDaemonRestart(_appliedStartupConfig);
    if (!needsRestart) return false;
    final restarted = await _restartDaemonWithExitGuard();
    return restarted ? true : null;
  }

  Future<bool> _restartDaemonWithExitGuard() async {
    final activeExit = '${_status?['exitNode'] ?? ''}'.trim();
    if (activeExit.isNotEmpty) {
      final confirmed = await showActiveExitRestartDialog(context, activeExit);
      if (!confirmed || !mounted) return false;
    }
    return _changeDaemon(DaemonAction.restart);
  }

  Future<bool> _stopDaemonWithExitGuard() async {
    final activeExit = '${_status?['exitNode'] ?? ''}'.trim();
    if (activeExit.isNotEmpty) {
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
    if (activeExit.isNotEmpty) {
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
    if (action == 'uninstall') {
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
}
