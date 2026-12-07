import 'center.dart' show Json;
import 'local_node.dart' show TrustedNodeIdentity;

/// Desktop daemon configuration persisted in [DesktopSettings] and passed to
/// `acktierd daemon` / `acktierd service install`.
class DesktopNodeConfig {
  const DesktopNodeConfig({
    this.tlsCaPath = '',
    this.tunMode = 'auto',
    this.ifName = 'acktier0',
    this.mtu = 1280,
    this.exitForwarding = 'auto',
    this.enableUpnp = true,
    this.enableLanDiscovery = true,
    this.blockDirectBypass = false,
    this.exitNoFallback = false,
    this.allowInsecureHttp = false,
    this.relayMode = 'auto',
    this.canRelay = false,
    this.maxRelayMbps = 0,
    this.controlLeaseTtl = '4h',
    this.advertisedRoutes = '',
    this.hostname = '',
    this.autoStartAfterApproval = false,
  });

  factory DesktopNodeConfig.fromJson(Json map) {
    final tunMode = switch (map['tunMode']) {
      'os' => 'os',
      'memory' => 'memory',
      _ => 'auto',
    };
    final exitForwarding = switch (map['exitForwarding']) {
      'userspace' => 'userspace',
      'kernel' => 'kernel',
      _ => 'auto',
    };
    final relayMode = switch (map['relayMode']) {
      'on' => 'on',
      'off' => 'off',
      _ => 'auto',
    };
    final rawMtu = map['mtu'];
    final parsedMtu = rawMtu is num
        ? rawMtu.toInt()
        : int.tryParse('$rawMtu') ?? 1280;
    final rawMbps = map['maxRelayMbps'];
    final parsedMbps = rawMbps is num
        ? rawMbps.toDouble()
        : double.tryParse('$rawMbps') ?? 0;
    final rawIfName = '${map['ifName'] ?? ''}'.trim();
    final rawLease = '${map['controlLeaseTtl'] ?? ''}'.trim();
    return DesktopNodeConfig(
      tlsCaPath: '${map['tlsCaPath'] ?? ''}'.trim(),
      tunMode: tunMode,
      ifName: rawIfName.isEmpty ? 'acktier0' : rawIfName,
      mtu: parsedMtu.clamp(1280, 65535),
      exitForwarding: exitForwarding,
      enableUpnp: map['enableUpnp'] != false,
      enableLanDiscovery: map['enableLanDiscovery'] != false,
      blockDirectBypass: map['blockDirectBypass'] == true,
      exitNoFallback: map['exitNoFallback'] == true,
      allowInsecureHttp: map['allowInsecureHttp'] == true,
      relayMode: relayMode,
      canRelay: map['canRelay'] == true,
      maxRelayMbps: parsedMbps.isFinite && parsedMbps >= 0 ? parsedMbps : 0,
      controlLeaseTtl: rawLease.isEmpty ? '4h' : rawLease,
      advertisedRoutes: '${map['advertisedRoutes'] ?? ''}'.trim(),
      hostname: '${map['hostname'] ?? ''}'.trim(),
      autoStartAfterApproval: map['autoStartAfterApproval'] == true,
    );
  }

  final String tlsCaPath;
  final String tunMode;
  final String ifName;
  final int mtu;
  final String exitForwarding;
  final bool enableUpnp;
  final bool enableLanDiscovery;
  final bool blockDirectBypass;
  final bool exitNoFallback;
  final bool allowInsecureHttp;
  final String relayMode;
  final bool canRelay;
  final double maxRelayMbps;
  final String controlLeaseTtl;
  final String advertisedRoutes;
  final String hostname;
  final bool autoStartAfterApproval;

  DesktopNodeConfig copyWith({
    String? tlsCaPath,
    String? tunMode,
    String? ifName,
    int? mtu,
    String? exitForwarding,
    bool? enableUpnp,
    bool? enableLanDiscovery,
    bool? blockDirectBypass,
    bool? exitNoFallback,
    bool? allowInsecureHttp,
    String? relayMode,
    bool? canRelay,
    double? maxRelayMbps,
    String? controlLeaseTtl,
    String? advertisedRoutes,
    String? hostname,
    bool? autoStartAfterApproval,
  }) => DesktopNodeConfig(
    tlsCaPath: tlsCaPath ?? this.tlsCaPath,
    tunMode: tunMode ?? this.tunMode,
    ifName: ifName ?? this.ifName,
    mtu: mtu ?? this.mtu,
    exitForwarding: exitForwarding ?? this.exitForwarding,
    enableUpnp: enableUpnp ?? this.enableUpnp,
    enableLanDiscovery: enableLanDiscovery ?? this.enableLanDiscovery,
    blockDirectBypass: blockDirectBypass ?? this.blockDirectBypass,
    exitNoFallback: exitNoFallback ?? this.exitNoFallback,
    allowInsecureHttp: allowInsecureHttp ?? this.allowInsecureHttp,
    relayMode: relayMode ?? this.relayMode,
    canRelay: canRelay ?? this.canRelay,
    maxRelayMbps: maxRelayMbps ?? this.maxRelayMbps,
    controlLeaseTtl: controlLeaseTtl ?? this.controlLeaseTtl,
    advertisedRoutes: advertisedRoutes ?? this.advertisedRoutes,
    hostname: hostname ?? this.hostname,
    autoStartAfterApproval:
        autoStartAfterApproval ?? this.autoStartAfterApproval,
  );

  Json toJson({bool includeExitProtection = true}) => {
    'tlsCaPath': tlsCaPath,
    'tunMode': tunMode,
    'ifName': ifName,
    'mtu': mtu,
    'exitForwarding': exitForwarding,
    'enableUpnp': enableUpnp,
    'enableLanDiscovery': enableLanDiscovery,
    if (includeExitProtection) 'blockDirectBypass': blockDirectBypass,
    if (includeExitProtection) 'exitNoFallback': exitNoFallback,
    'allowInsecureHttp': allowInsecureHttp,
    'relayMode': relayMode,
    'canRelay': canRelay,
    'maxRelayMbps': maxRelayMbps,
    'controlLeaseTtl': controlLeaseTtl,
    'advertisedRoutes': advertisedRoutes,
    'hostname': hostname,
    'autoStartAfterApproval': autoStartAfterApproval,
  };

  /// Returns true only when startup-bound options changed and require restarting
  /// `acktierd` (avoiding unnecessary TUN teardown / exit-route leaks).
  bool requiresDaemonRestart(DesktopNodeConfig applied) =>
      tunMode != applied.tunMode ||
      ifName != applied.ifName ||
      mtu != applied.mtu ||
      exitForwarding != applied.exitForwarding ||
      allowInsecureHttp != applied.allowInsecureHttp ||
      tlsCaPath != applied.tlsCaPath;

  /// Payload for `PUT /local/v1/runtime-config` (applied in-process without
  /// restarting `acktierd` or interrupting TUN / exit routes).
  ///
  /// Exit protection flags (`blockDirectBypass` and `exitNoFallback`) are owned
  /// by the Overview exit-protection control via `PATCH /local/v1/exit-node` and
  /// intentionally omitted here so saving unrelated Config settings never
  /// clobbers live daemon protection state.
  Json toRuntimeConfigUpdate() {
    final routes = advertisedRoutes
        .split(RegExp(r'[,;\n]+'))
        .map((e) => e.trim())
        .where((e) => e.isNotEmpty)
        .toList();
    return {
      if (hostname.trim().isNotEmpty) 'hostname': hostname.trim(),
      'advertisedRoutes': routes,
      'relayMode': relayMode,
      'canRelay': canRelay,
      'maxRelayMbps': maxRelayMbps,
      'enableUpnp': enableUpnp,
      'enableLanDiscovery': enableLanDiscovery,
      if (controlLeaseTtl.trim().isNotEmpty)
        'controlLeaseTTL': controlLeaseTtl.trim(),
    };
  }

  /// Only the supported desktop startup options; host and routes are part of
  /// enrollment, and endpoints and listener configuration are managed separately.
  Map<String, String> toDaemonOptions() => {
    'tun': tunMode,
    'ifname': ifName,
    'mtu': '$mtu',
    'exit-forwarding': exitForwarding,
    'upnp': '$enableUpnp',
    'lan-discovery': '$enableLanDiscovery',
    'insecure-http': '$allowInsecureHttp',
    'relay-mode': relayMode,
    'can-relay': '$canRelay',
    'relay-max-mbps': '$maxRelayMbps',
    'control-lease-ttl': controlLeaseTtl,
    if (tlsCaPath.isNotEmpty) 'tls-ca': tlsCaPath,
  };
}

/// Optional desktop configuration & enrollment-reset capability implemented by
/// standalone desktop runtimes without breaking external [LocalNodeRuntime]
/// implementations.
abstract interface class DesktopConfigRuntime {
  DesktopNodeConfig get nodeConfig;
  void saveNodeConfig(DesktopNodeConfig config);
  Future<void> deleteEnrollment({TrustedNodeIdentity? trusted});
}
