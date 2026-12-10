import 'center.dart' show Json;
import 'daemon_service.dart';
import 'desktop_node_config.dart';
import 'desktop_settings.dart';
import 'local_node.dart';
import 'local_node_runtime.dart';

typedef CompleteTrustedSetup = Future<void> Function(
  LocalNodeClient client,
  String executable,
  TrustedNodeIdentity identity,
);

class StandaloneLocalNodeRuntime
    implements
        LocalNodeRuntime,
        DesktopConfigRuntime,
        DesktopSystemRoutingRuntime,
        DecentralizedNodeRuntime {
  StandaloneLocalNodeRuntime({
    LocalNodeClient? client,
    this.settings,
    this.completeTrustedSetup = completeTrustedLocalSetup,
  }) : _ownsClient = client == null,
       _executable = defaultDaemonExecutable() {
    _client = client ?? LocalNodeClient(daemonExecutable: _executable);
    _endpointSetting = _client.isAutoMode ? '' : _client.activeEndpoint;
  }

  final DesktopSettings? settings;
  final CompleteTrustedSetup completeTrustedSetup;
  late LocalNodeClient _client;
  bool _ownsClient;
  String _executable;
  late String _endpointSetting;

  @override
  LocalNodeClient get client => _client;
  @override
  String get executable => _executable;
  @override
  String get endpointSetting => _endpointSetting;
  @override
  String get activeEndpoint => _client.activeEndpoint;
  @override
  bool get isKernelIpc => _client.isKernelIpc;
  @override
  bool get targetsLocalDaemon => _client.targetsLocalDaemon;

  @override
  Future<LocalNodeRuntimeStatus> inspect() async {
    final client = _client;
    final executable = _executable;
    final service = await queryDaemonServiceStatus(executable);
    final path = enrollmentStatePath(client, service);
    return (
      service: service,
      enrollment: path == null
          ? null
          : await querySavedEnrollment(executable, path),
    );
  }

  @override
  bool matchesService(DaemonServiceStatus? status) =>
      serviceMatchesEndpoint(_client, status);

  @override
  DesktopNodeConfig get nodeConfig =>
      _savedNodeConfig ?? const DesktopNodeConfig();
  late DesktopNodeConfig? _savedNodeConfig = settings?.savedNodeConfig;

  @override
  void saveNodeConfig(DesktopNodeConfig config) {
    settings?.saveNodeConfig(config);
    _savedNodeConfig = config;
  }

  @override
  Future<void> deleteEnrollment({TrustedNodeIdentity? trusted}) async {
    await deleteLocalEnrollment(_client, _executable, trusted: trusted);
    settings?.clearTrustedNode();
  }

  @override
  Future<void> change(DaemonAction action, {bool applySettings = false}) => changeLocalDaemon(
    _client,
    _executable,
    action,
    nodeConfig: action != DaemonAction.restart || applySettings
        ? _savedNodeConfig
        : null,
  );

  @override
  Future<void> controlService(String action) => action == 'install'
      ? enableSystemRouting()
      : controlDaemonService(_executable, action);

  @override
  Future<void> enableSystemRouting() async {
    final client = _client;
    final executable = _executable;
    final config = await enableLocalSystemRouting(client, executable, nodeConfig);
    if (_client == client && _executable == executable) saveNodeConfig(config);
  }

  @override
  Future<void> join(Json request) => joinCenterBeforeStartup(
    _client,
    _executable,
    request,
    nodeConfig: _savedNodeConfig,
  );

  @override
  Future<void> finishTrustedSetup(TrustedNodeIdentity identity) =>
      completeTrustedSetup == completeTrustedLocalSetup
      ? completeTrustedLocalSetup(
          _client,
          _executable,
          identity,
          nodeConfig: _savedNodeConfig,
        )
      : completeTrustedSetup(_client, _executable, identity);

  @override
  TrustedNodeIdentity? detectTrustedNode({String? explicitDir}) {
    final desktopSettings = settings;
    return desktopSettings == null
        ? detectLocalTrustedNode(explicitDir: explicitDir)
        : desktopSettings.detectTrustedNode(explicitDir: explicitDir);
  }

  @override
  void saveTrustedNode(TrustedNodeIdentity identity) =>
      settings?.saveTrustedNode(identity);

  @override
  void configure(String endpoint, String executable) {
    final nextEndpoint = endpoint.trim();
    final nextExecutable = executable.trim().isEmpty
        ? defaultDaemonExecutable()
        : executable.trim();
    final nextClient = LocalNodeClient(
      baseUrl: nextEndpoint.isEmpty ? 'auto' : nextEndpoint,
      daemonExecutable: nextExecutable,
    );
    if (_ownsClient) _client.close();
    _ownsClient = true;
    _client = nextClient;
    _endpointSetting = nextEndpoint;
    _executable = nextExecutable;
  }

  @override
  Future<Json> p2pStatus() => _client.p2pStatus();

  @override
  Future<Json> p2pInit(Json body) => _client.p2pInit(body);

  @override
  Future<Json> p2pInvite(Json body) => _client.p2pInvite(body);

  @override
  Future<Json> p2pJoin(Json body) => _client.p2pJoin(body);

  @override
  Future<Json> p2pApprove(String nodeKey) => _client.p2pApprove(nodeKey);

  @override
  Future<Json> p2pRevoke(String nodeKey) => _client.p2pRevoke(nodeKey);

  @override
  Future<Json> p2pRecoveryExport(String passphrase) =>
      _client.p2pRecoveryExport(passphrase);

  @override
  Future<Json> p2pRecoveryImport(Json body) => _client.p2pRecoveryImport(body);

  void dispose() {
    if (_ownsClient) _client.close();
  }
}
