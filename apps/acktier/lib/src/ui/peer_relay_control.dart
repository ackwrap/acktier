import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import 'cockpit_widgets.dart';
import 'device_labels.dart';
import 'peer_transport_control.dart';
import 'shared.dart';
import 'theme.dart';

part 'peer_relay_hops_panel.dart';
part 'peer_relay_widgets.dart';

class PeerRelayControl extends StatefulWidget {
  const PeerRelayControl({
    super.key,
    required this.peer,
    required this.peers,
    required this.onSelected,
    this.onSelectRelayHops,
    this.onSetTransport,
    this.listeners,
    this.reportedPathOnly = false,
  });

  final Json peer;
  final List<Json> peers;
  final Future<void> Function(String peer, String relay) onSelected;
  final Future<void> Function(String peer, String relay, List<Json> hops)?
  onSelectRelayHops;
  final Future<void> Function(String peer, String protocol)? onSetTransport;
  final Object? listeners;
  final bool reportedPathOnly;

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
            onSelectRelayHops: control.onSelectRelayHops,
            onSetTransport: control.onSetTransport,
            listeners: control.listeners,
            reportedPathOnly: control.reportedPathOnly,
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
    this.onSelectRelayHops,
    this.onSetTransport,
    this.listeners,
    required this.reportedPathOnly,
  });

  final Json peer;
  final List<Json> peers;
  final Future<void> Function(String peer, String relay) onSelected;
  final Future<void> Function(String peer, String relay, List<Json> hops)?
  onSelectRelayHops;
  final Future<void> Function(String peer, String protocol)? onSetTransport;
  final Object? listeners;
  final bool reportedPathOnly;

  @override
  State<_PeerRelayDialog> createState() => _PeerRelayDialogState();
}

class _PeerRelayDialogState extends State<_PeerRelayDialog> {
  bool _saving = false;
  bool _saved = false;
  Object? _error;
  late String _selectedRelay = '${widget.peer['peerRelay'] ?? 'auto'}';
  late String _directTransport = '${widget.peer['peerTransport'] ?? 'auto'}';
  late List<Json> _relayHops = _readRelayHops(widget.peer);
  final Map<String, String> _hopTransports = {};

  List<Json> _readRelayHops(Json peer) {
    final relay = '${peer['peerRelay'] ?? 'auto'}';
    final targetKey = '${peer['nodePublicKey'] ?? ''}';
    if (relay == 'auto' || relay.isEmpty || targetKey.isEmpty) {
      return const [];
    }
    final raw = (peer['peerRelayHops'] as List? ?? const [])
        .whereType<Json>()
        .toList();
    if (raw.length >= 2) {
      return [
        for (final h in raw)
          {
            'peer': '${h['peer'] ?? ''}',
            'protocol': '${h['protocol'] ?? 'auto'}',
          },
      ];
    }
    return [
      {'peer': relay, 'protocol': 'auto'},
      {'peer': targetKey, 'protocol': 'auto'},
    ];
  }

  @override
  void didUpdateWidget(covariant _PeerRelayDialog oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.peer['peerRelay'] != widget.peer['peerRelay'] ||
        oldWidget.peer['peerRelayHops'] != widget.peer['peerRelayHops']) {
      _selectedRelay = '${widget.peer['peerRelay'] ?? 'auto'}';
      _relayHops = _readRelayHops(widget.peer);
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

  String _peerLabelByKey(String key) {
    if (key == widget.peer['nodePublicKey']) {
      return deviceNameWithAlias(
        widget.peer,
        '${widget.peer['name'] ?? widget.peer['ipv4'] ?? key}',
      );
    }
    final found = widget.peers
        .where((p) => p['nodePublicKey'] == key)
        .firstOrNull;
    if (found != null) {
      return deviceNameWithAlias(
        found,
        '${found['name'] ?? found['ipv4'] ?? key}',
      );
    }
    return key.length > 12 ? key.substring(0, 12) : key;
  }

  Future<void> _commitRelayChain(String via, List<Json> nextHops) async {
    if (_saving) return;
    final targetKey = widget.peer['nodePublicKey'] as String;
    final prevRelay = _selectedRelay;
    final prevHops = _relayHops;
    setState(() {
      _saving = true;
      _saved = false;
      _error = null;
      _selectedRelay = via;
      _relayHops = nextHops;
    });
    try {
      final isSimpleAuto = via == 'auto' || nextHops.isEmpty;
      final isSimpleSingleRelay =
          !isSimpleAuto &&
          nextHops.length == 2 &&
          nextHops[1]['peer'] == targetKey &&
          (nextHops[0]['protocol'] ?? 'auto') == 'auto' &&
          (nextHops[1]['protocol'] ?? 'auto') == 'auto';
      if (isSimpleAuto) {
        await widget.onSelected(targetKey, 'auto');
      } else if (isSimpleSingleRelay || widget.onSelectRelayHops == null) {
        await widget.onSelected(targetKey, via);
      } else {
        await widget.onSelectRelayHops!(targetKey, via, nextHops);
      }
      if (mounted) setState(() => _saved = true);
    } catch (error) {
      if (mounted) {
        setState(() {
          _selectedRelay = prevRelay;
          _relayHops = prevHops;
          _error = error;
        });
      }
    } finally {
      if (mounted) setState(() => _saving = false);
    }
  }

  Future<void> _selectRelay(String via) async {
    if (_saving) return;
    final targetKey = widget.peer['nodePublicKey'] as String;
    if (via == 'auto') {
      if (_selectedRelay == 'auto') return;
      await _commitRelayChain('auto', const []);
      return;
    }
    if (_relayHops.length >= 2) {
      if (_selectedRelay == via && _relayHops.length == 2) return;
      final middle = _relayHops
          .sublist(1, _relayHops.length - 1)
          .where((h) => h['peer'] != via)
          .toList();
      await _commitRelayChain(via, [
        {'peer': via, 'protocol': _relayHops.first['protocol'] ?? 'auto'},
        ...middle,
        {'peer': targetKey, 'protocol': _relayHops.last['protocol'] ?? 'auto'},
      ]);
      return;
    }
    await _commitRelayChain(via, [
      {'peer': via, 'protocol': 'auto'},
      {'peer': targetKey, 'protocol': 'auto'},
    ]);
  }

  Future<void> _selectHopProtocol(int hopIndex, String protocol) async {
    if (_saving || hopIndex < 0 || hopIndex >= _relayHops.length) return;
    if ((_relayHops[hopIndex]['protocol'] ?? 'auto') == protocol) return;
    if (widget.onSelectRelayHops == null) {
      if (hopIndex == 0 && widget.onSetTransport != null) {
        await _selectDirectProtocol('${_relayHops[0]['peer']}', protocol);
      }
      return;
    }
    final next = [
      for (final (idx, hop) in _relayHops.indexed)
        idx == hopIndex ? {...hop, 'protocol': protocol} : {...hop},
    ];
    await _commitRelayChain('${next.first['peer']}', next);
  }

  Future<void> _setTransitHopSlot(int slotIndex, String hopKey) async {
    if (_saving || slotIndex < 0 || slotIndex > 2) return;
    final targetKey = widget.peer['nodePublicKey'] as String;
    if (slotIndex == 0) {
      if (hopKey.isEmpty) {
        await _selectRelay('auto');
      } else {
        await _selectRelay(hopKey);
      }
      return;
    }
    if (_relayHops.length < 2) return;
    final transit = _relayHops
        .sublist(0, _relayHops.length - 1)
        .map((h) => {...h})
        .toList();
    final dest = {..._relayHops.last, 'peer': targetKey};
    if (hopKey.isEmpty) {
      final kept = transit.take(slotIndex).toList();
      await _commitRelayChain('${kept.first['peer']}', [...kept, dest]);
      return;
    }
    if (slotIndex < transit.length) {
      transit[slotIndex] = {
        'peer': hopKey,
        'protocol': transit[slotIndex]['protocol'] ?? 'auto',
      };
      for (var i = transit.length - 1; i > slotIndex; i--) {
        if (transit[i]['peer'] == hopKey) transit.removeAt(i);
      }
    } else if (slotIndex == transit.length) {
      transit.add({'peer': hopKey, 'protocol': 'auto'});
    } else {
      return;
    }
    await _commitRelayChain('${transit.first['peer']}', [...transit, dest]);
  }

  Future<void> _removeTransitHop(int hopIndex) async {
    if (_saving || hopIndex < 1 || hopIndex >= _relayHops.length - 1) return;
    final next = [
      for (final (idx, hop) in _relayHops.indexed)
        if (idx != hopIndex) {...hop},
    ];
    await _commitRelayChain('${next.first['peer']}', next);
  }

  Future<void> _selectDirectProtocol(String peerKey, String protocol) async {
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

  String _candidateDropdownLabel(BuildContext context, Json candidate) {
    final name = deviceNameWithAlias(
      candidate,
      '${candidate['name'] ?? candidate['ipv4'] ?? candidate['nodePublicKey']}',
    );
    final parts = <String>[name];
    final ip = '${candidate['ipv4'] ?? ''}'.trim();
    if (ip.isNotEmpty) parts.add(ip);
    final rtt = _positiveRtt(candidate['rttMillis']);
    if (candidate['online'] == true && rtt != null) {
      parts.add('${rtt.toStringAsFixed(1)} ms');
    } else if (!_relayAvailable(candidate)) {
      parts.add(tr(context, 'Selected relay unavailable'));
    }
    return parts.join(' · ');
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
    final isPinned = _selectedRelay != 'auto' && _relayHops.isNotEmpty;
    final supportsSourceRoute = widget.onSelectRelayHops != null;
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
    final reportedPath = awaitingPath
        ? const <Json>[]
        : (widget.peer['pathHops'] as List? ?? const [])
              .whereType<Json>()
              .toList(growable: false);
    final originName = tr(
      context,
      '${reportedPath.firstOrNull?['from'] ?? 'Local'}',
    );
    final path =
        widget.reportedPathOnly ||
            reportedPath.isNotEmpty ||
            !isPinned ||
            !supportsSourceRoute
        ? reportedPath
        : [
            for (final (idx, hop) in _relayHops.indexed)
              {
                'from': idx == 0
                    ? originName
                    : _peerLabelByKey('${_relayHops[idx - 1]['peer']}'),
                'to': _peerLabelByKey('${hop['peer']}'),
                'toKey': hop['peer'],
                'protocol': hop['protocol'] == 'auto' ? '' : hop['protocol'],
              },
          ];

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
    final firstHopName = firstHop == null
        ? ''
        : deviceNameWithAlias(
            firstHop,
            '${firstHop['name'] ?? firstHop['ipv4'] ?? firstHopKey}',
          );
    final canEditDirectProtocol =
        !isPinned &&
        firstHopKey is String &&
        currentHopTransport != null &&
        setTransport != null;
    final canEditLegacyPinnedFirstHop =
        isPinned &&
        !supportsSourceRoute &&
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
          configuredHopKeys: isPinned && supportsSourceRoute
              ? [for (final h in _relayHops) '${h['peer'] ?? ''}']
              : const [],
          emptyLabel: awaitingPath
              ? 'Waiting for route'
              : widget.peer['activePath'] == 'unavailable-peer-relay'
              ? 'Selected relay unavailable'
              : 'No path reported',
          firstHopEditable:
              (canEditDirectProtocol || canEditLegacyPinnedFirstHop) &&
              firstHopKey == path.firstOrNull?['toKey'],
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
                const _StepBadge(number: '1'),
                Expanded(
                  child: Text(
                    tr(
                      context,
                      isPinned && supportsSourceRoute
                          ? 'Relay route (Hops 1–3)'
                          : 'First-hop relay',
                    ),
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
                            : () => _selectDirectProtocol(key, 'auto'),
                        child: Text(tr(context, 'Switch direct link to Auto')),
                      ),
                  ],
                ),
              )
            else if (isPinned && supportsSourceRoute)
              _RelayHopSlotsPanel(
                key: ValueKey('peer-relay-$key'),
                targetKey: key,
                relayHops: _relayHops,
                candidates: candidates,
                saving: _saving,
                onSelectAuto: () => _selectRelay('auto'),
                onSelectHopSlot: _setTransitHopSlot,
                candidateLabel: (c) => _candidateDropdownLabel(context, c),
              )
            else ...[
              ConstrainedBox(
                key: ValueKey('peer-relay-$key'),
                constraints: const BoxConstraints(maxHeight: 200),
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
          ],
        ),
        if (isPinned && supportsSourceRoute)
          Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            spacing: 8,
            children: [
              Row(
                spacing: 7,
                children: [
                  const _StepBadge(number: '2'),
                  Text(
                    tr(context, 'Per-hop protocols'),
                    style: theme.textTheme.titleSmall,
                  ),
                ],
              ),
              for (final (idx, hop) in _relayHops.indexed)
                _PerHopProtocolCard(
                  key: ValueKey('peer-hop-proto-$idx'),
                  hopIndex: idx,
                  fromLabel: idx == 0
                      ? originName
                      : _peerLabelByKey('${_relayHops[idx - 1]['peer']}'),
                  toLabel: _peerLabelByKey('${hop['peer']}'),
                  selectedProtocol: '${hop['protocol'] ?? 'auto'}',
                  saving: _saving,
                  isLocalFirstHop: idx == 0,
                  listenerEnabled: _listenerEnabled,
                  onSelectProtocol: (proto) => _selectHopProtocol(idx, proto),
                  onRemoveHop: idx >= 1 && idx < _relayHops.length - 1
                      ? () => _removeTransitHop(idx)
                      : null,
                ),
            ],
          )
        else if (canEditDirectProtocol || canEditLegacyPinnedFirstHop)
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
                    onTap: () => _selectDirectProtocol(firstHopKey, 'auto'),
                  ),
                  _ProtocolPill(
                    label: tr(context, 'Force direct'),
                    selected: currentHopTransport == 'direct',
                    enabled: !_saving,
                    onTap: () => _selectDirectProtocol(firstHopKey, 'direct'),
                  ),
                  if (currentHopTransport == 'first')
                    const _ProtocolPill(
                      label: 'First connection',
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
                      onTap: () =>
                          _selectDirectProtocol(firstHopKey, entry.key),
                    ),
                ],
              ),
            ],
          ),
        Text(
          tr(
            context,
            isPinned && supportsSourceRoute
                ? 'Per-hop relays and protocols are source-routed from this device; return traffic strictly follows the same path and protocols without falling back.'
                : 'Each relay chooses its next hop automatically. The displayed downstream route is estimated from node reports.',
          ),
          style: theme.textTheme.bodySmall?.copyWith(color: palette.muted),
        ),
        if (_error case final error?) FailureText(error),
      ],
    );

    return Dialog(
      insetPadding: const EdgeInsets.symmetric(horizontal: 16, vertical: 20),
      child: SizedBox(
        width: 740,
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
                              child: buildRoute(maxDiagramHeight: 280),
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
