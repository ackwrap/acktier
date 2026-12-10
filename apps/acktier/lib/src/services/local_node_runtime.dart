import 'center.dart' show Json;
import 'daemon_service.dart'
    show DaemonAction, DaemonServiceStatus, SavedEnrollment;
import 'local_node.dart' show TrustedNodeIdentity;
import 'node_backend.dart';

typedef LocalNodeRuntimeStatus = ({
  DaemonServiceStatus? service,
  SavedEnrollment? enrollment,
});

/// Optional process and offline enrollment management. A host with an
/// in-process node can omit this interface altogether.
abstract interface class LocalNodeRuntime {
  LocalNodeBackend get client;
  String get executable;
  String get endpointSetting;
  String get activeEndpoint;
  bool get isKernelIpc;
  bool get targetsLocalDaemon;
  Future<LocalNodeRuntimeStatus> inspect();
  bool matchesService(DaemonServiceStatus? status);
  Future<void> change(DaemonAction action, {bool applySettings = false});
  Future<void> controlService(String action);
  Future<void> join(Json request);
  Future<void> finishTrustedSetup(TrustedNodeIdentity identity);
  TrustedNodeIdentity? detectTrustedNode({String? explicitDir});
  void saveTrustedNode(TrustedNodeIdentity identity);
  void configure(String endpoint, String executable);
}

/// A native desktop runtime that can obtain OS privileges for system routing.
abstract interface class DesktopSystemRoutingRuntime {
  Future<void> enableSystemRouting();
}

/// Optional decentralized zero-center P2P operations exposed by a runtime.
abstract interface class DecentralizedNodeRuntime {
  Future<Json> p2pStatus();
  Future<Json> p2pInit(Json body);
  Future<Json> p2pInvite(Json body);
  Future<Json> p2pJoin(Json body);
  Future<Json> p2pApprove(String nodeKey);
  Future<Json> p2pRevoke(String nodeKey);
  Future<Json> p2pRecoveryExport(String passphrase);
  Future<Json> p2pRecoveryImport(Json body);
}
