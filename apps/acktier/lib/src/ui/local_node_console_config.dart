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
  TransportListenerConfiguration configuration,
  Json? status,
) => AppDestination(
  'Config',
  Icons.tune_rounded,
  AppPage(
    children: [
      TransportListenersPanel(configuration: configuration, status: status),
    ],
  ),
);

extension _LocalNodeConsoleEnrollment on _LocalNodeConsoleState {
  bool _savedAutoStart() => _runtime is DesktopConfigRuntime
      ? (_runtime as DesktopConfigRuntime).nodeConfig.autoStartAfterApproval
      : false;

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
    await _submitJoin(request, autoStart: wantAutoStart);
  }

  Future<void> _joinFromConfig(Json body) {
    final daemonOffline =
        _status == null && _runtime?.targetsLocalDaemon == true;
    return _submitJoin(body, autoStart: daemonOffline);
  }

  Future<void> _submitJoin(Json request, {required bool autoStart}) async {
    _setAutoStartAfterApproval(autoStart);
    _startupApprovalChecked = true;
    final ok = await _joinCenter(request);
    if (ok &&
        autoStart &&
        mounted &&
        _status == null &&
        _enrollment?.ready == true) {
      _setAutoStartAfterApproval(false);
      await _startDaemon();
    }
  }

  Future<bool> _joinCenter(Json body) async {
    var pending = false;
    final ok = await _runAction(() async {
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
        if (error.code == 'daemon_enrollment_pending' ||
            error.detail?.contains('waiting for owner approval') == true) {
          pending = true;
          return;
        }
        if (error.detail?.contains('no owner configured:') == true) {
          throw const AppFailure('daemon_enrollment_trust_missing');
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
    await _runAction(() async {
      if (_trustStore.busy) throw const AppFailure('enrollment_trust_busy');
      _stopLiveWatch();
      try {
        await configRuntime.deleteEnrollment(trusted: _trustedNode);
        await _trustStore.forget();
        if (_trustStore.error case final error?) throw error;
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
    }, notice: 'Local mesh config deleted', notifyFailure: true);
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
}
