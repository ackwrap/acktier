import 'center.dart' show Json;

enum TransportListenerProtocol {
  udp('UDP'),
  hy2('HY2'),
  anytls('AnyTLS'),
  tcp('TCP');

  const TransportListenerProtocol(this.label);
  final String label;
}

/// Empty addresses disable a listener. Port 0 selects an automatic port.
class TransportListeners {
  const TransportListeners({
    this.udp = '',
    this.hy2 = '',
    this.anytls = '',
    this.tcp = '',
  });

  factory TransportListeners.fromJson(
    Json values, {
    TransportListeners defaults = const TransportListeners(),
  }) => TransportListeners(
    udp: values['udp'] as String? ?? defaults.udp,
    hy2: values['hy2'] as String? ?? defaults.hy2,
    anytls: values['anytls'] as String? ?? defaults.anytls,
    tcp: values['tcp'] as String? ?? defaults.tcp,
  );

  static const automaticAddress = '0.0.0.0:0';
  final String udp;
  final String hy2;
  final String anytls;
  final String tcp;

  String address(TransportListenerProtocol protocol) => switch (protocol) {
    TransportListenerProtocol.udp => udp,
    TransportListenerProtocol.hy2 => hy2,
    TransportListenerProtocol.anytls => anytls,
    TransportListenerProtocol.tcp => tcp,
  };

  Json toJson() => {
    for (final protocol in TransportListenerProtocol.values)
      protocol.name: address(protocol),
  };
}

/// The embedding host persists settings and applies them on node startup.
class TransportListenerConfiguration {
  const TransportListenerConfiguration({required this.load, this.save});

  final Future<TransportListeners> Function() load;
  final Future<void> Function(TransportListeners)? save;
}
