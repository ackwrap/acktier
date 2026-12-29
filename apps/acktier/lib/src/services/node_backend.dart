import 'center.dart' show AppFailure, Json;

enum NodeCapability {
  nodes,
  ping,
  netCheck,
  dns,
  roam,
  icmpSimulation,
  peerTransport,
  peerRelay,
  exitNode,
  logs,
  configuration,
  enrollment,
  trustImport,
  trustedPolicy,
  deviceKey,
  decentralized,
}

const desktopNodeCapabilities = {
  NodeCapability.nodes,
  NodeCapability.ping,
  NodeCapability.netCheck,
  NodeCapability.dns,
  NodeCapability.roam,
  NodeCapability.icmpSimulation,
  NodeCapability.peerTransport,
  NodeCapability.peerRelay,
  NodeCapability.exitNode,
  NodeCapability.logs,
  NodeCapability.decentralized,
};

const mobileNodeCapabilities = {
  NodeCapability.nodes,
  NodeCapability.ping,
  NodeCapability.netCheck,
  NodeCapability.dns,
  NodeCapability.roam,
  NodeCapability.icmpSimulation,
  NodeCapability.peerTransport,
  NodeCapability.peerRelay,
  NodeCapability.configuration,
  NodeCapability.enrollment,
  NodeCapability.trustImport,
  NodeCapability.trustedPolicy,
  NodeCapability.deviceKey,
  NodeCapability.decentralized,
};

bool supportsNodeDiagnostics(Set<NodeCapability> capabilities) =>
    capabilities.contains(NodeCapability.ping) ||
    capabilities.contains(NodeCapability.netCheck) ||
    capabilities.contains(NodeCapability.dns) ||
    capabilities.contains(NodeCapability.roam);

/// Operations on the node itself, independent of the host's process manager.
abstract class LocalNodeBackend {
  const LocalNodeBackend();

  Future<Json> status();
  Future<Json> mesh() async => const {};
  Stream<Json> watch() => Stream.error(const AppFailure('watch_unsupported'));
  Future<List<Json>> logs() async => const [];
  Future<Json> netCheck() async => throw UnsupportedError('NetCheck');
  Future<Json> lookupDns(String name) async => throw UnsupportedError('DNS');
  Future<Json> up(Json body) async => throw UnsupportedError('Enrollment');
  Future<void> down() async => throw UnsupportedError('Disconnect');
  Future<void> setExitNode(
    String? exitNode, {
    bool? allowLanAccess,
    bool? blockDirectBypass,
    bool? exitNoFallback,
    List<String>? exitBypass,
    List<String>? exitBypassDomains,
    List<String>? exitBypassDns,
  }) async => throw UnsupportedError('Exit node');
  Future<void> setExitProtection(
    String expectedExit, {
    required bool blockDirectBypass,
    required bool exitNoFallback,
  }) async => throw UnsupportedError('Exit protection');
  Future<Json> exitUpstreamStatus() async =>
      throw UnsupportedError('Exit upstream');
  Future<Json> internetExits(String target, {String? id, String? expected}) async =>
      throw UnsupportedError('Internet exits');
  Future<Json> exitPublication([Json? config]) async =>
      throw UnsupportedError('Exit publication');
  Future<Json> setExitUpstream(Json body) async =>
      throw UnsupportedError('Exit upstream');
  Future<Json> rotateExitUpstream() async =>
      throw UnsupportedError('Exit upstream');
  Future<void> setIcmpSimulation(Json config) async =>
      throw UnsupportedError('System ping simulation');
  Future<void> setPeerTransport(String peer, String protocol) async =>
      throw UnsupportedError('Peer transport');
  Future<void> setPeerRelay(
    String peer,
    String relay, {
    List<Json>? hops,
  }) async => throw UnsupportedError('Peer relay');
  Future<void> updateRuntimeConfig(Json body) async =>
      throw UnsupportedError('Runtime config');
  Future<Json> ping(String target, {int timeoutMs = 3000}) async =>
      throw UnsupportedError('Ping');
  Future<void> notifyNetworkChange() async => throw UnsupportedError('Roam');
  Future<Json> p2pStatus() async => throw UnsupportedError('Decentralized');
  Future<Json> p2pInit(Json body) async =>
      throw UnsupportedError('Decentralized');
  Future<Json> p2pInvite(Json body) async =>
      throw UnsupportedError('Decentralized');
  Future<Json> p2pJoin(Json body) async =>
      throw UnsupportedError('Decentralized');
  Future<Json> p2pApprove(String nodeKey) async =>
      throw UnsupportedError('Decentralized');
  Future<Json> p2pRevoke(String nodeKey) async =>
      throw UnsupportedError('Decentralized');
  Future<Json> p2pRecoveryExport(String passphrase) async =>
      throw UnsupportedError('Decentralized');
  Future<Json> p2pRecoveryImport(Json body) async =>
      throw UnsupportedError('Decentralized');
}

typedef MobileNodeReply = ({Json? status, Object? data});

/// Mobile node operations. Connecting to the platform VPN is a separate API.
abstract interface class MobileNodeBackend {
  Future<Json?> invokeStatus(String command, [Object? arguments]);
  Future<MobileNodeReply> rpc(String action, [Json payload = const {}]);
}

/// The host owns permission prompts and the lifetime of its one system VPN.
abstract interface class MobileVpnControl {
  Future<Json?> connect();
  Future<Json?> disconnect();
}
