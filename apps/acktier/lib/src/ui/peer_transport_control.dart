import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import 'shared.dart';

const peerTransportNames = {
  'udp': 'UDP',
  'tcp': 'TCP',
  'hy2': 'Hysteria2',
  'anytls': 'AnyTLS',
};

bool isRelayedPeerPath(Object? path) =>
    path == 'peer-relay' || path == 'relay' || path == 'unavailable-peer-relay';

bool hasPinnedPeerRelay(Object? relay) =>
    relay is String && relay.isNotEmpty && relay != 'auto';

String unavailablePeerTransport(BuildContext context, String path) {
  if (path == 'unavailable-direct') {
    return tr(context, 'Direct path unavailable');
  }
  if (path == 'unavailable-peer-relay') {
    return tr(context, 'Selected relay unavailable');
  }
  final protocol = path.substring('unavailable-'.length);
  final name = peerTransportNames[protocol] ?? protocol;
  return tr(context, '{0} unavailable').replaceFirst('{0}', name);
}

class PeerTransportControl extends StatefulWidget {
  const PeerTransportControl({
    super.key,
    required this.current,
    required this.listeners,
    required this.onSelected,
    this.showLabel = true,
  });

  final String current;
  final Object? listeners;
  final Future<void> Function(String) onSelected;
  final bool showLabel;

  @override
  State<PeerTransportControl> createState() => _PeerTransportControlState();
}

class _PeerTransportControlState extends State<PeerTransportControl> {
  bool _saving = false;
  Object? _error;

  Future<void> _select(String? protocol) async {
    if (protocol == null || protocol == widget.current) return;
    setState(() {
      _saving = true;
      _error = null;
    });
    try {
      await widget.onSelected(protocol);
    } catch (error) {
      if (mounted) setState(() => _error = error);
    } finally {
      if (mounted) setState(() => _saving = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final current = widget.current;
    final listeners = widget.listeners;
    final autoLabel = tr(context, 'Automatic');
    final directLabel = tr(context, 'Force direct');
    final mode =
        current == 'auto' ||
            current == 'direct' ||
            peerTransportNames.containsKey(current)
        ? current
        : null;
    final theme = Theme.of(context);
    Widget caption(String value) => Text(
      value,
      maxLines: 1,
      overflow: TextOverflow.ellipsis,
      style: theme.textTheme.bodySmall,
    );
    return SizedBox(
      width: MediaQuery.textScalerOf(context).scale(148),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        spacing: 4,
        children: [
          if (widget.showLabel)
            Text(
              tr(context, 'Direct link lock'),
              style: theme.textTheme.bodySmall,
            ),
          Tooltip(
            message: tr(
              context,
              'Match the protocol at both ends of this direct link.',
            ),
            child: InputDecorator(
              decoration: const InputDecoration(
                isDense: true,
                contentPadding: EdgeInsetsDirectional.fromSTEB(10, 6, 6, 6),
              ),
              child: DropdownButtonHideUnderline(
                child: DropdownButton<String>(
                  key: const ValueKey('peer-transport'),
                  isExpanded: true,
                  isDense: true,
                  value: mode,
                  hint: caption(tr(context, 'First connection')),
                  selectedItemBuilder: (_) => [
                    caption(autoLabel),
                    caption(directLabel),
                    for (final name in peerTransportNames.values) caption(name),
                  ],
                  items: [
                    DropdownMenuItem(value: 'auto', child: Text(autoLabel)),
                    DropdownMenuItem(value: 'direct', child: Text(directLabel)),
                    for (final protocol in peerTransportNames.entries)
                      DropdownMenuItem(
                        value: protocol.key,
                        enabled:
                            listeners is! Map ||
                            (listeners[protocol.key]?.toString().isNotEmpty ??
                                false),
                        child: Text(protocol.value),
                      ),
                  ],
                  onChanged: _saving ? null : _select,
                ),
              ),
            ),
          ),
          if (_error case final error?) FailureText(error),
        ],
      ),
    );
  }
}
