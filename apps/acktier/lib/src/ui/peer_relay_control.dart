import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import 'device_labels.dart';
import 'peer_transport_control.dart';
import 'shared.dart';
import 'theme.dart';

class PeerRelayControl extends StatelessWidget {
  const PeerRelayControl({
    super.key,
    required this.peer,
    required this.peers,
    required this.onSelected,
    this.onSetTransport,
    this.listeners,
  });

  final Json peer;
  final List<Json> peers;
  final Future<void> Function(String peer, String relay) onSelected;
  final Future<void> Function(String peer, String protocol)? onSetTransport;
  final Object? listeners;

  @override
  Widget build(BuildContext context) {
    if (peer['nodePublicKey'] is! String || peer['peerRelay'] is! String) {
      return const SizedBox.shrink();
    }
    return OutlinedButton(
      style: compactCockpitButtonStyle(context),
      onPressed: () => showDialog<void>(
        context: context,
        builder: (_) => _PeerRelayDialog(
          peer: peer,
          peers: peers,
          onSelected: onSelected,
          onSetTransport: onSetTransport,
          listeners: listeners,
        ),
      ),
      child: Text(tr(context, 'Path settings')),
    );
  }
}

class _PeerRelayDialog extends StatefulWidget {
  const _PeerRelayDialog({
    required this.peer,
    required this.peers,
    required this.onSelected,
    this.onSetTransport,
    this.listeners,
  });

  final Json peer;
  final List<Json> peers;
  final Future<void> Function(String peer, String relay) onSelected;
  final Future<void> Function(String peer, String protocol)? onSetTransport;
  final Object? listeners;

  @override
  State<_PeerRelayDialog> createState() => _PeerRelayDialogState();
}

class _PeerRelayDialogState extends State<_PeerRelayDialog> {
  bool _saving = false;
  Object? _error;

  Future<void> _select(String? via) async {
    if (via == null || via == widget.peer['peerRelay']) return;
    setState(() {
      _saving = true;
      _error = null;
    });
    try {
      await widget.onSelected(widget.peer['nodePublicKey'] as String, via);
      if (mounted) Navigator.of(context).pop();
    } catch (error) {
      if (mounted) setState(() => _error = error);
    } finally {
      if (mounted) setState(() => _saving = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final key = widget.peer['nodePublicKey'];
    final current = widget.peer['peerRelay'];
    if (key is! String || key.isEmpty || current is! String) {
      return const SizedBox.shrink();
    }
    final directLocked = peerTransportNames.containsKey(
      widget.peer['peerTransport'],
    );
    final candidates = <String, String>{};
    for (final peer in widget.peers) {
      final candidate = peer['nodePublicKey'];
      if (candidate is String &&
          candidate.isNotEmpty &&
          candidate != key &&
          (candidate == current ||
              (peer['online'] == true && peer['canRelay'] == true))) {
        candidates[candidate] = deviceNameWithAlias(
          peer,
          '${peer['name'] ?? peer['ipv4'] ?? candidate}',
        );
      }
    }
    if (current != 'auto') {
      candidates.putIfAbsent(
        current,
        () => tr(context, 'Selected relay unavailable'),
      );
    }
    final path = (widget.peer['pathHops'] as List? ?? const [])
        .whereType<Json>();
    final firstHopKey =
        path.firstOrNull?['toKey'] ?? (current == 'auto' ? null : current);
    final firstHop = widget.peers
        .where((peer) => peer['nodePublicKey'] == firstHopKey)
        .firstOrNull;
    final transport = firstHop?['peerTransport'];
    final setTransport = widget.onSetTransport;
    final name = deviceNameWithAlias(
      widget.peer,
      '${widget.peer['name'] ?? widget.peer['ipv4'] ?? key}',
    );
    final labels = Theme.of(context).textTheme;
    return AlertDialog(
      title: Text('${tr(context, 'Path settings')}: $name'),
      scrollable: true,
      content: SizedBox(
        width: 380,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          spacing: 8,
          children: [
            Text(tr(context, 'Current path'), style: labels.titleSmall),
            if (path.isEmpty)
              Text(
                widget.peer['activePath'] == 'unavailable-peer-relay'
                    ? tr(context, 'Selected relay unavailable')
                    : '—',
              ),
            for (final hop in path)
              Row(
                spacing: 12,
                children: [
                  Expanded(
                    child: Text(
                      '${tr(context, '${hop['from']}')} → '
                      '${tr(context, '${hop['to']}')}',
                    ),
                  ),
                  Text(
                    peerTransportNames[hop['protocol']] ??
                        '${hop['protocol'] ?? '—'}',
                  ),
                ],
              ),
            const Divider(),
            Text(tr(context, 'First-hop relay'), style: labels.titleSmall),
            if (directLocked)
              Text(
                tr(context, 'Set the direct link to Automatic first.'),
                style: Theme.of(context).textTheme.bodySmall,
              )
            else
              DropdownButtonHideUnderline(
                child: DropdownButton<String>(
                  key: ValueKey('peer-relay-$key'),
                  value: current,
                  isDense: true,
                  isExpanded: true,
                  items: [
                    DropdownMenuItem(
                      value: 'auto',
                      child: Text(tr(context, 'Automatic')),
                    ),
                    for (final entry in candidates.entries)
                      DropdownMenuItem(
                        value: entry.key,
                        child: Text(
                          entry.value,
                          overflow: TextOverflow.ellipsis,
                        ),
                      ),
                  ],
                  onChanged: _saving ? null : _select,
                ),
              ),
            Text(
              tr(
                context,
                'Each relay chooses its next hop automatically. The displayed downstream route is estimated from node reports.',
              ),
            ),
            if (firstHopKey is String &&
                transport is String &&
                setTransport != null) ...[
              Text(tr(context, 'First-hop protocol'), style: labels.titleSmall),
              PeerTransportControl(
                current: transport,
                listeners: widget.listeners,
                showLabel: false,
                onSelected: (value) async {
                  await setTransport(firstHopKey, value);
                  if (context.mounted) Navigator.of(context).pop();
                },
              ),
            ],
            if (_error case final error?) FailureText(error),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: _saving ? null : () => Navigator.of(context).pop(),
          child: Text(tr(context, 'Close')),
        ),
      ],
    );
  }
}
