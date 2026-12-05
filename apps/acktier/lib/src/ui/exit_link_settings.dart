import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import 'cockpit_widgets.dart';
import 'peer_transport_control.dart';
import 'theme.dart';

Json? _findExitPeer(List<Json> peers, String target) => peers
    .where(
      (peer) => [
        peer['name'],
        peer['nodePublicKey'],
        peer['ipv4'],
        peer['ipv6'],
      ].contains(target),
    )
    .firstOrNull;

String? exitLinkRouteBadge(Json status, String exit) {
  if (exit.isEmpty) return null;
  final peers = (status['peers'] as List? ?? const [])
      .whereType<Json>()
      .toList();
  final exitPeer = _findExitPeer(peers, exit);
  final path = exitPeer?['activePath'];
  if (path == 'relay') return 'Via center relay';
  if (exitPeer == null) return 'Waiting for route';
  return null;
}

class ExitLinkSettings extends StatelessWidget {
  const ExitLinkSettings({
    super.key,
    required this.status,
    required this.exit,
    required this.onPeerTransport,
    this.embedded = false,
  });

  final Json status;
  final String exit;
  final Future<void> Function(String, String)? onPeerTransport;
  final bool embedded;

  @override
  Widget build(BuildContext context) {
    final peers = (status['peers'] as List? ?? const [])
        .whereType<Json>()
        .toList();
    final self = status['selfName'] as String? ?? tr(context, 'This device');
    final exitPeer = _findExitPeer(peers, exit);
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
    final p = CockpitPalette.of(context);

    if (embedded) {
      if (!validChain) {
        return const SizedBox.shrink(key: ValueKey('exit-link-settings'));
      }
      return Container(
        key: const ValueKey('exit-link-settings'),
        padding: const EdgeInsets.only(top: 6),
        decoration: BoxDecoration(
          border: Border(top: BorderSide(color: p.border)),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          spacing: 6,
          children: [
            for (var i = 0; i + 1 < chain.length; i++)
              _hop(
                context,
                chain[i],
                chain[i + 1],
                i == 0 ? _findExitPeer(peers, chain[i + 1]) : null,
              ),
          ],
        ),
      );
    }

    final hopsBody = Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: 10,
      children: [
        const CockpitPanelHeader(
          icon: Icons.alt_route_rounded,
          title: 'Exit link settings',
          subtitle:
              'Different hops can use different protocols. Match both ends of each hop.',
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
        else ...[
          for (var i = 0; i + 1 < chain.length; i++)
            _hop(
              context,
              chain[i],
              chain[i + 1],
              i == 0 ? _findExitPeer(peers, chain[i + 1]) : null,
            ),
        ],
      ],
    );

    return Card(
      key: const ValueKey('exit-link-settings'),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 14),
        child: hopsBody,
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
      spacing: embedded ? 6 : 8,
      children: [
        if (!embedded) const Divider(height: 1),
        Wrap(
          alignment: WrapAlignment.spaceBetween,
          crossAxisAlignment: WrapCrossAlignment.center,
          spacing: 12,
          runSpacing: 6,
          children: [
            Text(
              '$from → $to',
              style: embedded
                  ? theme.textTheme.bodySmall?.copyWith(
                      fontWeight: FontWeight.w700,
                    )
                  : theme.textTheme.titleSmall,
            ),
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
