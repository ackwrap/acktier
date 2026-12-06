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
  Future<void> change(DaemonAction action);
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
