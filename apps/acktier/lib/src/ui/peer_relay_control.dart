import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import 'cockpit_widgets.dart';
import 'device_labels.dart';
import 'peer_transport_control.dart';
import 'shared.dart';
import 'theme.dart';

part 'peer_relay_widgets.dart';

class PeerRelayControl extends StatefulWidget {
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
  State<PeerRelayControl> createState() => _PeerRelayControlState();
}

class _PeerRelayControlState extends State<PeerRelayControl> {
  ValueNotifier<PeerRelayControl>? _openDialog;

  @override
  void didUpdateWidget(covariant PeerRelayControl oldWidget) {
    super.didUpdateWidget(oldWidget);
    final dialog = _openDialog;
    if (dialog == null) return;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted && identical(_openDialog, dialog)) dialog.value = widget;
    });
  }

  Future<void> _showDialog() async {
    if (_openDialog != null) return;
    final updates = ValueNotifier(widget);
    _openDialog = updates;
    try {
      await showDialog<void>(
        context: context,
        builder: (_) => ValueListenableBuilder(
          valueListenable: updates,
          builder: (_, control, _) => _PeerRelayDialog(
            peer: control.peer,
            peers: control.peers,
            onSelected: control.onSelected,
            onSetTransport: control.onSetTransport,
            listeners: control.listeners,
          ),
        ),
      );
    } finally {
      _openDialog = null;
      updates.dispose();
    }
  }

  @override
  Widget build(BuildContext context) {
    if (widget.peer['nodePublicKey'] is! String ||
        widget.peer['peerRelay'] is! String) {
      return const SizedBox.shrink();
    }
    return OutlinedButton(
      style: compactCockpitButtonStyle(context),
      onPressed: _showDialog,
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
  bool _saved = false;
  Object? _error;
  late String _selectedRelay = '${widget.peer['peerRelay'] ?? 'auto'}';
  late String _directTransport = '${widget.peer['peerTransport'] ?? 'auto'}';
  final Map<String, String> _hopTransports = {};

  @override
  void didUpdateWidget(covariant _PeerRelayDialog oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.peer['peerRelay'] != widget.peer['peerRelay']) {
      _selectedRelay = '${widget.peer['peerRelay'] ?? 'auto'}';
    }
    if (oldWidget.peer['peerTransport'] != widget.peer['peerTransport']) {
      _directTransport = '${widget.peer['peerTransport'] ?? 'auto'}';
    }
    if (_hopTransports.isEmpty) return;
    for (final peer in widget.peers) {
      final key = peer['nodePublicKey'];
      if (_hopTransports[key] == peer['peerTransport']) {
        _hopTransports.remove(key);
      }
    }
  }

  Future<void> _selectRelay(String via) async {
    if (_saving || via == _selectedRelay) return;
    final previous = _selectedRelay;
    setState(() {
      _saving = true;
      _saved = false;
      _error = null;
      _selectedRelay = via;
    });
    try {
      await widget.onSelected(widget.peer['nodePublicKey'] as String, via);
      if (mounted) setState(() => _saved = true);
    } catch (error) {
      if (mounted) {
        setState(() {
          _selectedRelay = previous;
          _error = error;
        });
      }
    } finally {
      if (mounted) setState(() => _saving = false);
    }
  }

  Future<void> _selectProtocol(String peerKey, String protocol) async {
    final setTransport = widget.onSetTransport;
    if (_saving || setTransport == null) return;
    final isDirectLink = peerKey == widget.peer['nodePublicKey'];
    final previousDirect = _directTransport;
    final previousHop = _hopTransports[peerKey];
    setState(() {
      _saving = true;
      _saved = false;
      _error = null;
      if (isDirectLink) {
        _directTransport = protocol;
      } else {
        _hopTransports[peerKey] = protocol;
      }
    });
    try {
      await setTransport(peerKey, protocol);
      if (mounted) setState(() => _saved = true);
    } catch (error) {
      if (mounted) {
        setState(() {
          _directTransport = previousDirect;
          if (previousHop == null) {
            _hopTransports.remove(peerKey);
          } else {
            _hopTransports[peerKey] = previousHop;
          }
          _error = error;
        });
      }
    } finally {
      if (mounted) setState(() => _saving = false);
    }
  }

  List<Json> _sortedCandidates(String targetKey) {
    final list = <Json>[];
    for (final candidate in widget.peers) {
      final candidateKey = candidate['nodePublicKey'];
      if (candidateKey is String &&
          candidateKey.isNotEmpty &&
          candidateKey != targetKey &&
          (candidateKey == _selectedRelay || _relayAvailable(candidate))) {
        list.add(candidate);
      }
    }
    list.sort((a, b) {
      final aSel = a['nodePublicKey'] == _selectedRelay ? 0 : 1;
      final bSel = b['nodePublicKey'] == _selectedRelay ? 0 : 1;
      if (aSel != bSel) return aSel.compareTo(bSel);
      final aOnline = a['online'] == true ? 0 : 1;
      final bOnline = b['online'] == true ? 0 : 1;
      if (aOnline != bOnline) return aOnline.compareTo(bOnline);
      final aRtt = _positiveRtt(a['rttMillis']) ?? 99999;
      final bRtt = _positiveRtt(b['rttMillis']) ?? 99999;
      if (aRtt != bRtt) return aRtt.compareTo(bRtt);
      return '${a['name'] ?? ''}'.compareTo('${b['name'] ?? ''}');
    });
    return list;
  }

  bool _relayAvailable(Json candidate) =>
      candidate['online'] == true && candidate['canRelay'] == true;

  double? _positiveRtt(Object? raw) {
    if (raw is num && raw.isFinite && raw > 0) return raw.toDouble();
    return null;
  }

  String _candidateLinkBadge(BuildContext context, Json candidate) {
    final active = '${candidate['activePath'] ?? ''}';
    if (active.startsWith('direct-')) {
      final proto = active.substring('direct-'.length);
      return peerTransportNames[proto] ?? proto.toUpperCase();
    }
    if (active == 'peer-relay') return tr(context, 'Peer relay');
    if (active == 'relay') return tr(context, 'Center relay');
    return '';
  }

  Color _rttColor(CockpitPalette p, double rtt) {
    if (rtt < 100) return p.ok;
    if (rtt < 300) return p.warn;
    return p.danger;
  }

  bool _listenerEnabled(String protocol) {
    final listeners = widget.listeners;
    if (listeners is! Map) return true;
    return listeners[protocol]?.toString().isNotEmpty ?? false;
  }

  (String, PillTone) _pathStatus(BuildContext context) {
    final active = '${widget.peer['activePath'] ?? ''}';
    if (active.startsWith('unavailable-')) {
      return (unavailablePeerTransport(context, active), PillTone.warn);
    }
    if (active.startsWith('direct-')) {
      return (tr(context, 'Direct'), PillTone.ok);
    }
    if (active == 'peer-relay') {
      return (tr(context, 'Peer relay'), PillTone.info);
    }
    if (active == 'relay') {
      return (tr(context, 'Center relay'), PillTone.warn);
    }
    return (tr(context, 'No path reported'), PillTone.neutral);
  }

  @override
  Widget build(BuildContext context) {
    final key = widget.peer['nodePublicKey'];
    if (key is! String || key.isEmpty || widget.peer['peerRelay'] is! String) {
      return const SizedBox.shrink();
    }
    final directLocked =
        _directTransport == 'direct' ||
        peerTransportNames.containsKey(_directTransport);
    final directModeLabel = _directTransport == 'direct'
        ? tr(context, 'Force direct')
        : peerTransportNames[_directTransport] ?? _directTransport;
    final candidates = _sortedCandidates(key);
    final missingSelected =
        _selectedRelay != 'auto' &&
        !widget.peers.any((p) => p['nodePublicKey'] == _selectedRelay);
    final awaitingPath = _selectedRelay != widget.peer['peerRelay'];
    final path = awaitingPath
        ? const <Json>[]
        : (widget.peer['pathHops'] as List? ?? const [])
              .whereType<Json>()
              .toList(growable: false);
    final firstHopKey =
        (_selectedRelay != 'auto' ? _selectedRelay : null) ??
        path.firstOrNull?['toKey'];
    final firstHop = firstHopKey is String
        ? widget.peers
              .where((peer) => peer['nodePublicKey'] == firstHopKey)
              .firstOrNull
        : null;
    final rawHopTransport = firstHopKey == key
        ? _directTransport
        : firstHop?['peerTransport'];
    final currentHopTransport = firstHopKey is String
        ? (_hopTransports[firstHopKey] ??
              (rawHopTransport is String ? rawHopTransport : null))
        : null;
    final setTransport = widget.onSetTransport;
    final name = deviceNameWithAlias(
      widget.peer,
      '${widget.peer['name'] ?? widget.peer['ipv4'] ?? key}',
    );
    final ipv4 = '${widget.peer['ipv4'] ?? ''}'.trim();
    final targetRtt = awaitingPath
        ? null
        : _positiveRtt(widget.peer['rttMillis']);
    final (statusLabel, statusTone) = awaitingPath
        ? (tr(context, 'Waiting for route'), PillTone.neutral)
        : _pathStatus(context);
    final theme = Theme.of(context);
    final palette = CockpitPalette.of(context);
    final originName = tr(context, '${path.firstOrNull?['from'] ?? 'Local'}');
    final firstHopName = firstHop == null
        ? ''
        : deviceNameWithAlias(
            firstHop,
            '${firstHop['name'] ?? firstHop['ipv4'] ?? firstHopKey}',
          );
    final canEditProtocol =
        firstHopKey is String &&
        currentHopTransport != null &&
        setTransport != null;

    Widget buildRoute({required double maxDiagramHeight}) => Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: 10,
      children: [
        Row(
          children: [
            Expanded(
              child: Text(
                tr(context, 'Current path'),
                style: theme.textTheme.titleSmall,
              ),
            ),
            if (path.isNotEmpty)
              Text(
                path.length == 1
                    ? tr(context, '1 hop')
                    : tr(
                        context,
                        '{0} hops',
                      ).replaceFirst('{0}', '${path.length}'),
                style: theme.textTheme.bodySmall?.copyWith(
                  color: palette.muted,
                ),
              ),
          ],
        ),
        _PeerPathDiagram(
          path: path,
          maxHeight: maxDiagramHeight,
          emptyLabel: awaitingPath
              ? 'Waiting for route'
              : widget.peer['activePath'] == 'unavailable-peer-relay'
              ? 'Selected relay unavailable'
              : 'No path reported',
          firstHopEditable:
              canEditProtocol && firstHopKey == path.firstOrNull?['toKey'],
        ),
      ],
    );

    final settings = Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: 14,
      children: [
        Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          spacing: 8,
          children: [
            Row(
              spacing: 7,
              children: [
                _StepBadge(number: '1'),
                Expanded(
                  child: Text(
                    tr(context, 'First-hop relay'),
                    style: theme.textTheme.titleSmall,
                  ),
                ),
                if (_saving)
                  SizedBox(
                    width: 14,
                    height: 14,
                    child: CircularProgressIndicator(
                      strokeWidth: 2,
                      color: palette.teal,
                    ),
                  ),
              ],
            ),
            if (directLocked)
              Container(
                key: ValueKey('peer-relay-$key'),
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: palette.warnSoft,
                  borderRadius: BorderRadius.circular(10),
                  border: Border.all(
                    color: palette.warn.withValues(alpha: .42),
                  ),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  spacing: 10,
                  children: [
                    Text(
                      '${tr(context, 'Set the direct link to Automatic first.')} ($directModeLabel)',
                      style: theme.textTheme.bodySmall,
                    ),
                    if (setTransport != null)
                      OutlinedButton(
                        style: compactCockpitButtonStyle(context).copyWith(
                          foregroundColor: WidgetStatePropertyAll(palette.warn),
                          side: WidgetStatePropertyAll(
                            BorderSide(
                              color: palette.warn.withValues(alpha: .5),
                            ),
                          ),
                        ),
                        onPressed: _saving
                            ? null
                            : () => _selectProtocol(key, 'auto'),
                        child: Text(tr(context, 'Switch direct link to Auto')),
                      ),
                  ],
                ),
              )
            else
              ConstrainedBox(
                key: ValueKey('peer-relay-$key'),
                constraints: const BoxConstraints(maxHeight: 220),
                child: SingleChildScrollView(
                  primary: false,
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    spacing: 6,
                    children: [
                      _RelayOptionCard(
                        title: tr(context, 'Automatic'),
                        subtitle: tr(
                          context,
                          'Direct first, auto-relay when needed',
                        ),
                        selected: _selectedRelay == 'auto',
                        enabled: !_saving,
                        onTap: () => _selectRelay('auto'),
                      ),
                      if (missingSelected)
                        _RelayOptionCard(
                          title: tr(context, 'Selected relay unavailable'),
                          subtitle: _selectedRelay,
                          selected: true,
                          warn: true,
                          enabled: false,
                          onTap: null,
                        ),
                      for (final candidate in candidates)
                        _RelayOptionCard(
                          title: deviceNameWithAlias(
                            candidate,
                            '${candidate['name'] ?? candidate['ipv4'] ?? candidate['nodePublicKey']}',
                          ),
                          subtitle: _relayAvailable(candidate)
                              ? '${candidate['ipv4'] ?? ''}'.trim()
                              : tr(context, 'Selected relay unavailable'),
                          badge: _candidateLinkBadge(context, candidate),
                          rttText:
                              candidate['online'] == true &&
                                  _positiveRtt(candidate['rttMillis']) != null
                              ? '${_positiveRtt(candidate['rttMillis'])!.toStringAsFixed(1)} ms'
                              : null,
                          rttColor: _positiveRtt(candidate['rttMillis']) != null
                              ? _rttColor(
                                  palette,
                                  _positiveRtt(candidate['rttMillis'])!,
                                )
                              : null,
                          selected:
                              _selectedRelay == candidate['nodePublicKey'],
                          warn: !_relayAvailable(candidate),
                          enabled: !_saving && _relayAvailable(candidate),
                          onTap: () => _selectRelay(
                            candidate['nodePublicKey'] as String,
                          ),
                        ),
                      if (candidates.isEmpty && !missingSelected)
                        Padding(
                          padding: const EdgeInsets.symmetric(vertical: 4),
                          child: Text(
                            tr(
                              context,
                              'No other online relay nodes available',
                            ),
                            style: theme.textTheme.bodySmall?.copyWith(
                              color: palette.muted,
                            ),
                          ),
                        ),
                    ],
                  ),
                ),
              ),
          ],
        ),
        if (canEditProtocol)
          Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            spacing: 8,
            children: [
              Wrap(
                spacing: 8,
                runSpacing: 4,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  Row(
                    mainAxisSize: MainAxisSize.min,
                    spacing: 7,
                    children: [
                      const _StepBadge(number: '2'),
                      Text(
                        tr(context, 'First-hop protocol'),
                        style: theme.textTheme.titleSmall,
                      ),
                    ],
                  ),
                  if (firstHopName.isNotEmpty)
                    Text(
                      tr(context, 'Applies to {0} → {1}')
                          .replaceFirst('{0}', originName)
                          .replaceFirst('{1}', firstHopName),
                      style: theme.textTheme.bodySmall?.copyWith(
                        color: palette.muted,
                      ),
                    ),
                ],
              ),
              Wrap(
                key: const ValueKey('peer-transport'),
                spacing: 6,
                runSpacing: 6,
                children: [
                  _ProtocolPill(
                    label: tr(context, 'Automatic'),
                    selected: currentHopTransport == 'auto',
                    enabled: !_saving,
                    onTap: () => _selectProtocol(firstHopKey, 'auto'),
                  ),
                  _ProtocolPill(
                    label: tr(context, 'Force direct'),
                    selected: currentHopTransport == 'direct',
                    enabled: !_saving,
                    onTap: () => _selectProtocol(firstHopKey, 'direct'),
                  ),
                  if (currentHopTransport == 'first')
                    _ProtocolPill(
                      label: tr(context, 'First connection'),
                      selected: true,
                      enabled: false,
                      onTap: null,
                    ),
                  for (final entry in peerTransportNames.entries)
                    _ProtocolPill(
                      label: entry.value,
                      selected: currentHopTransport == entry.key,
                      enabled: !_saving && _listenerEnabled(entry.key),
                      tooltip: _listenerEnabled(entry.key)
                          ? null
                          : tr(
                              context,
                              '{0} unavailable',
                            ).replaceFirst('{0}', entry.value),
                      onTap: () => _selectProtocol(firstHopKey, entry.key),
                    ),
                ],
              ),
            ],
          ),
        Text(
          tr(
            context,
            'Each relay chooses its next hop automatically. The displayed downstream route is estimated from node reports.',
          ),
          style: theme.textTheme.bodySmall?.copyWith(color: palette.muted),
        ),
        if (_error case final error?) FailureText(error),
      ],
    );

    return Dialog(
      insetPadding: const EdgeInsets.symmetric(horizontal: 16, vertical: 20),
      child: SizedBox(
        width: 720,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Padding(
              padding: const EdgeInsets.fromLTRB(20, 16, 12, 14),
              child: Row(
                spacing: 12,
                children: [
                  Container(
                    width: 38,
                    height: 38,
                    decoration: BoxDecoration(
                      color: palette.accentWash,
                      borderRadius: BorderRadius.circular(10),
                    ),
                    child: Icon(Icons.alt_route, color: palette.teal, size: 22),
                  ),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      spacing: 4,
                      children: [
                        Wrap(
                          spacing: 8,
                          runSpacing: 4,
                          crossAxisAlignment: WrapCrossAlignment.center,
                          children: [
                            Text(
                              tr(context, 'Path settings'),
                              style: theme.textTheme.titleMedium?.copyWith(
                                fontWeight: FontWeight.w700,
                              ),
                            ),
                            CockpitStatusPill(
                              label: statusLabel,
                              tone: statusTone,
                              compact: true,
                            ),
                          ],
                        ),
                        Wrap(
                          spacing: 8,
                          runSpacing: 2,
                          crossAxisAlignment: WrapCrossAlignment.center,
                          children: [
                            Text(
                              name,
                              style: theme.textTheme.bodySmall?.copyWith(
                                color: palette.ink,
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                            if (ipv4.isNotEmpty)
                              Text(
                                ipv4,
                                style: theme.textTheme.bodySmall?.copyWith(
                                  color: palette.muted,
                                  fontFamily: 'monospace',
                                ),
                              ),
                            if (targetRtt != null)
                              Text(
                                '${targetRtt.toStringAsFixed(1)} ms',
                                style: theme.textTheme.bodySmall?.copyWith(
                                  color: _rttColor(palette, targetRtt),
                                  fontWeight: FontWeight.w600,
                                ),
                              ),
                          ],
                        ),
                      ],
                    ),
                  ),
                  IconButton(
                    tooltip: tr(context, 'Close'),
                    icon: const Icon(Icons.close, size: 18),
                    onPressed: _saving
                        ? null
                        : () => Navigator.of(context).pop(),
                  ),
                ],
              ),
            ),
            Divider(height: 1, color: palette.border),
            Flexible(
              child: SingleChildScrollView(
                padding: const EdgeInsets.all(20),
                child: LayoutBuilder(
                  builder: (_, constraints) => constraints.maxWidth < 540
                      ? Column(
                          crossAxisAlignment: CrossAxisAlignment.stretch,
                          spacing: 16,
                          children: [
                            buildRoute(maxDiagramHeight: 168),
                            settings,
                          ],
                        )
                      : Row(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          spacing: 22,
                          children: [
                            Expanded(
                              flex: 10,
                              child: buildRoute(maxDiagramHeight: 260),
                            ),
                            Expanded(flex: 11, child: settings),
                          ],
                        ),
                ),
              ),
            ),
            Divider(height: 1, color: palette.border),
            Padding(
              padding: const EdgeInsets.fromLTRB(20, 10, 20, 14),
              child: Row(
                children: [
                  if (_saved && _error == null)
                    Row(
                      mainAxisSize: MainAxisSize.min,
                      spacing: 6,
                      children: [
                        Icon(
                          Icons.check_circle_outline_rounded,
                          size: 16,
                          color: palette.ok,
                        ),
                        Text(
                          tr(context, 'Relay selection saved'),
                          style: theme.textTheme.bodySmall?.copyWith(
                            color: palette.ok,
                          ),
                        ),
                      ],
                    ),
                  const Spacer(),
                  OutlinedButton(
                    style: compactCockpitButtonStyle(context),
                    onPressed: _saving
                        ? null
                        : () => Navigator.of(context).pop(),
                    child: Text(tr(context, 'Done')),
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}
