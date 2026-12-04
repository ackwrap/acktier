import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import 'cockpit_widgets.dart';
import 'peer_transport_control.dart';

class ExitLinkSettings extends StatelessWidget {
  const ExitLinkSettings({
    super.key,
    required this.status,
    required this.exit,
    required this.onPeerTransport,
  });

  final Json status;
  final String exit;
  final Future<void> Function(String, String)? onPeerTransport;

  Json? _findPeer(List<Json> peers, String target) => peers
      .where(
        (peer) => [
          peer['name'],
          peer['nodePublicKey'],
          peer['ipv4'],
          peer['ipv6'],
        ].contains(target),
      )
      .firstOrNull;

  @override
  Widget build(BuildContext context) {
    final peers = (status['peers'] as List? ?? const [])
        .whereType<Json>()
        .toList();
    final self = status['selfName'] as String? ?? tr(context, 'This device');
    final exitPeer = _findPeer(peers, exit);
    final target = exitPeer?['name'] as String? ?? exit;
    final path = exitPeer?['activePath'];
    final reportedHops = '${exitPeer?['meshHops'] ?? ''}'
        .split('->')
        .map((hop) => hop.trim())
        .where((hop) => hop.isNotEmpty);
    final chain = switch (path) {
      'peer-relay' => [self, ...reportedHops.skipWhile((hop) => hop == self)],
      'relay' => <String>[],
      _ => exitPeer == null ? <String>[] : [self, target],
    };
    final validChain =
        chain.length >= (path == 'peer-relay' ? 3 : 2) && chain.last == target;

    return Card(
      key: const ValueKey('exit-link-settings'),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          spacing: 10,
          children: [
            const CockpitPanelHeader(
              icon: Icons.alt_route_rounded,
              title: 'Exit link settings',
              subtitle: 'Different hops can use different protocols. Match both ends of each hop.',
            ),
            if (!validChain)
              Text(
                tr(
                  context,
                  path == 'relay'
                      ? 'This route uses the center relay.'
                      : 'Waiting for the exit route.',
                ),
              )
            else
              for (var i = 0; i + 1 < chain.length; i++)
                _hop(
                  context,
                  chain[i],
                  chain[i + 1],
                  i == 0 ? _findPeer(peers, chain[i + 1]) : null,
                ),
          ],
        ),
      ),
    );
  }

  Widget _hop(BuildContext context, String from, String to, Json? localPeer) {
    final theme = Theme.of(context);
    final setter = onPeerTransport;
    final key = localPeer?['nodePublicKey'];
    final current = localPeer?['peerTransport'];
    final editable =
        setter != null && key is String && key.isNotEmpty && current is String;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: 8,
      children: [
        const Divider(height: 1),
        Wrap(
          alignment: WrapAlignment.spaceBetween,
          crossAxisAlignment: WrapCrossAlignment.center,
          spacing: 18,
          runSpacing: 6,
          children: [
            Text('$from → $to', style: theme.textTheme.titleSmall),
            if (editable)
              PeerTransportControl(
                key: ValueKey(key),
                current: current,
                listeners: status['activeProtocols'],
                onSelected: (protocol) => setter(key, protocol),
              )
            else
              Text(
                tr(
                  context,
                  'Set on {0} and {1}.',
                ).replaceFirst('{0}', from).replaceFirst('{1}', to),
                style: theme.textTheme.bodySmall,
              ),
          ],
        ),
      ],
    );
  }
}
