import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import '../services/local_node.dart';
import '../services/node_backend.dart';
import 'cockpit_controls.dart';
import 'cockpit_widgets.dart';
import 'device_labels.dart';
import 'icmp_simulation.dart';
import 'local_node_overview.dart';
import 'p2p_mesh_badges.dart';
import 'peer_relay_control.dart';
import 'peer_transport_control.dart';
import 'self_exit_conflict_dialog.dart';
import 'shared.dart';
import 'theme.dart';
import 'topology_preview.dart';

part 'local_node_peer_row.dart';

class LocalNodePeersTab extends StatefulWidget {
  const LocalNodePeersTab({
    super.key,
    required this.status,
    required this.mesh,
    required this.client,
    required this.onRefresh,
    this.onSetExitNode,
    this.capabilities = desktopNodeCapabilities,
    this.showExitInfo = true,
    this.onManageNetwork,
    this.updateLabel,
  });

  final Json? status;
  final Json? mesh;
  final LocalNodeBackend client;
  final Set<NodeCapability> capabilities;

  /// False hides default routes and exit roles even with the exit capability.
  final bool showExitInfo;
  bool get _showExitControls =>
      showExitInfo && capabilities.contains(NodeCapability.exitNode);
  final VoidCallback onRefresh;
  final Future<void> Function(String? exitNode)? onSetExitNode;
  final VoidCallback? onManageNetwork;
  final String? updateLabel;

  @override
  State<LocalNodePeersTab> createState() => _LocalNodePeersTabState();
}

class _LocalNodePeersTabState extends State<LocalNodePeersTab> {
  String _query = '';
  String _filter = 'all';
  int _visibleLimit = 30;
  final Map<String, String> _pingNotes = {};
  String? _pingingKey;

  Future<void> _pingPeer(Json peer) async {
    final target = '${peer['ipv4'] ?? peer['name'] ?? ''}'.trim();
    final key = _peerKey(peer);
    if (target.isEmpty || _pingingKey != null) return;
    setState(() => _pingingKey = key);
    try {
      final res = await widget.client.ping(target);
      if (!mounted) return;
      final rtt = res['rttMillis'] as num?;
      final via = '${res['via'] ?? '—'}';
      final latency = rtt == null ? '—' : '${rtt.toStringAsFixed(1)} ms';
      setState(() => _pingNotes[key] = '$via · $latency');
    } catch (error) {
      if (!mounted) return;
      setState(() => _pingNotes[key] = describeFailure(context, error));
    } finally {
      if (mounted) setState(() => _pingingKey = null);
    }
  }

  Widget? _transportControl(Json peer, Json? status) {
    if (!hasCenterAuthorization(status) ||
        hasPinnedPeerRelay(peer['peerRelay'])) {
      return null;
    }
    final key = peer['nodePublicKey'];
    final current = peer['peerTransport'];
    if (key is! String || key.isEmpty || current is! String) return null;
    return PeerTransportControl(
      current: current,
      listeners: status?['activeProtocols'],
      showLabel: false,
      onSelected: (protocol) async {
        await widget.client.setPeerTransport(key, protocol);
        if (mounted) widget.onRefresh();
      },
    );
  }

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final status = widget.status;
    final daemonAvailable = status != null;
    final selfOnline = hasCenterAuthorization(status);
    final showTransport =
        selfOnline &&
        widget.capabilities.contains(NodeCapability.peerTransport);
    final center = localTopologyCenter(status);
    final localDevice = [
      status?['selfName'],
      status?['ipv4'],
      status?['ipv6'],
    ].whereType<String>().where((value) => value.isNotEmpty).join(' · ');
    final peers = (status?['peers'] as List? ?? const [])
        .whereType<Json>()
        .toList(growable: false);
    final online = peers.where((x) => x['online'] == true).toList();
    final directCount = online.where((x) => peerPathKind(x) == 'direct').length;
    final meshCount = online.where((x) => peerPathKind(x) == 'mesh').length;
    final directPct = online.isEmpty
        ? 0
        : ((directCount / online.length) * 100).round();
    final meshPct = online.isEmpty
        ? 0
        : ((meshCount / online.length) * 100).round();

    var rttSum = 0.0;
    var rttN = 0;
    for (final peer in online) {
      final r = (peer['rttMillis'] as num?)?.toDouble() ?? 0;
      if (r > 0) {
        rttSum += r;
        rttN++;
      }
    }
    final avgRtt = rttN > 0 ? '${(rttSum / rttN).toStringAsFixed(1)} ms' : '—';
    final relayedBytes =
        (widget.mesh?['peerRelayedBytes'] as num? ??
                widget.status?['peerRelayedBytes'] as num?)
            ?.toInt();

    final filtered = peers
        .where(
          (peer) =>
              (_filter == 'all' || peerPathKind(peer) == _filter) &&
              matchesPeerSearch(peer, _query),
        )
        .toList(growable: false);

    final routedPeers = peers.where((peer) {
      final kind = peerPathKind(peer);
      return kind == 'direct' ||
          kind == 'mesh' ||
          (kind == 'relay' && status?['centerRelaySignalingOnly'] != true);
    }).toList();
    routedPeers.sort((a, b) {
      final byName = '${a['name'] ?? ''}'.toLowerCase().compareTo(
        '${b['name'] ?? ''}'.toLowerCase(),
      );
      return byName != 0
          ? byName
          : '${a['nodePublicKey'] ?? _peerKey(a)}'.compareTo(
              '${b['nodePublicKey'] ?? _peerKey(b)}',
            );
    });

    return AppPage.workbench(
      children: [
        LayoutBuilder(
          builder: (context, constraints) => CockpitResponsiveGrid(
            minItemWidth: constraints.maxWidth < 560 ? 142 : 178,
            maxColumns: 4,
            spacing: 10,
            equalHeight: true,
            children: [
              CockpitKpiCard(
                dense: true,
                icon: Icons.layers_outlined,
                label: tr(context, 'Online mesh nodes'),
                value: selfOnline ? '${online.length} / ${peers.length}' : '—',
                tone: selfOnline ? PillTone.ok : PillTone.neutral,
                badge: selfOnline
                    ? CockpitStatusPill(
                        label: tr(context, 'Online'),
                        tone: PillTone.ok,
                        compact: true,
                        dot: true,
                      )
                    : null,
                subtitle: selfOnline
                    ? '${peers.length - online.length} ${tr(context, 'Offline')}'
                    : null,
              ),
              CockpitKpiCard(
                dense: true,
                icon: Icons.link_rounded,
                label: tr(context, 'Direct nodes'),
                value: daemonAvailable ? '$directCount' : '—',
                tone: PillTone.ok,
                subtitle: online.isEmpty
                    ? null
                    : '${tr(context, 'Of online')} $directPct%',
              ),
              CockpitKpiCard(
                dense: true,
                icon: Icons.account_tree_outlined,
                label: tr(context, 'Multi-hop nodes'),
                value: daemonAvailable ? '$meshCount' : '—',
                tone: PillTone.info,
                subtitle: online.isEmpty
                    ? null
                    : '${tr(context, 'Of online')} $meshPct%',
              ),
              CockpitKpiCard(
                dense: true,
                icon: Icons.bolt_rounded,
                label: tr(context, 'Relay volume'),
                value: relayedBytes == null
                    ? '—'
                    : formatBytesCompact(relayedBytes),
                tone: PillTone.neutral,
                accentColor: const Color(0xFF6366F1),
                subtitle: '${tr(context, 'Avg RTT')} $avgRtt',
              ),
            ],
          ),
        ),
        CockpitSectionCard(
          icon: Icons.hub_outlined,
          title: 'Nodes and path status',
          spacing: 10,
          trailing: Wrap(
            spacing: 8,
            runSpacing: 8,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              SingleChildScrollView(
                scrollDirection: Axis.horizontal,
                child: CockpitSegmentedBar<String>(
                  compact: true,
                  selected: _filter,
                  options: [
                    (value: 'all', label: tr(context, 'All')),
                    (value: 'direct', label: tr(context, 'Direct')),
                    (value: 'mesh', label: tr(context, 'Multi-hop')),
                    (value: 'relay', label: tr(context, 'Relay')),
                    (value: 'offline', label: tr(context, 'Offline')),
                  ],
                  onSelected: (v) => setState(() {
                    _filter = v;
                    _visibleLimit = 30;
                  }),
                ),
              ),
              if (widget.capabilities.contains(NodeCapability.icmpSimulation) &&
                  status?['icmpSimulation'] is Json)
                IcmpSimulationButton(
                  config: status!['icmpSimulation'] as Json,
                  save: (config) async {
                    await widget.client.setIcmpSimulation(config);
                    if (mounted) widget.onRefresh();
                  },
                ),
              CockpitSearchField(
                value: _query,
                hint: 'Search node name, IP or path',
                width: 210,
                onChanged: (v) => setState(() {
                  _query = v;
                  _visibleLimit = 30;
                }),
              ),
            ],
          ),
          children: [
            if ('${status?['exitNodeWarning'] ?? ''}'.trim() case final warning
                when widget._showExitControls && warning.isNotEmpty)
              CockpitNoticeBanner(
                tone: PillTone.warn,
                message: tr(context, warning),
              ),
            if (filtered.isEmpty)
              EmptyState(
                icon: Icons.devices_outlined,
                message: peers.isEmpty
                    ? 'No other devices in this network'
                    : 'No matching nodes',
              )
            else
              LayoutBuilder(
                builder: (context, box) {
                  final scale = MediaQuery.textScalerOf(context).scale(12) / 12;
                  final wideTable = box.maxWidth >= 880 * scale;
                  return Container(
                    clipBehavior: Clip.antiAlias,
                    decoration: BoxDecoration(
                      border: Border.all(color: p.border),
                      borderRadius: BorderRadius.circular(10),
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        if (wideTable)
                          _buildTableHeader(context, p, showTransport),
                        for (final peer in filtered.take(_visibleLimit)) ...[
                          const Divider(height: 1),
                          _PeerMatrixRow(
                            key: ValueKey<String>(
                              '${peer['nodePublicKey'] ?? peer['nodeKey'] ?? peer['name']}',
                            ),
                            peer: peer,
                            routes: peerDisplayRoutes(
                              peer,
                              showExitInfo: widget.showExitInfo,
                            ),
                            showTransport: showTransport,
                            transportControl: showTransport
                                ? _transportControl(peer, status)
                                : null,
                            relayControl:
                                selfOnline &&
                                    widget.capabilities.contains(
                                      NodeCapability.peerRelay,
                                    ) &&
                                    peer['peerRelay'] is String
                                ? PeerRelayControl(
                                    reportedPathOnly: true,
                                    peer: peer,
                                    peers: peers,
                                    listeners: status?['activeProtocols'],
                                    onSetTransport: showTransport
                                        ? (target, protocol) async {
                                            await widget.client
                                                .setPeerTransport(
                                                  target,
                                                  protocol,
                                                );
                                            if (mounted) widget.onRefresh();
                                          }
                                        : null,
                                    onSelected: (target, relay) async {
                                      await widget.client.setPeerRelay(
                                        target,
                                        relay,
                                      );
                                      if (mounted) widget.onRefresh();
                                    },
                                    onSelectRelayHops:
                                        (target, relay, hops) async {
                                          await widget.client.setPeerRelay(
                                            target,
                                            relay,
                                            hops: hops,
                                          );
                                          if (mounted) widget.onRefresh();
                                        },
                                  )
                                : null,
                            wide: wideTable,
                            currentExit: widget._showExitControls
                                ? '${status?['exitNode'] ?? ''}'
                                : '',
                            exitReachable:
                                status?['exitNodeState'] == 'reachable',
                            exitRoutesMissing:
                                status?['exitSystemRoutes'] == false,
                            pinging: _pingingKey == _peerKey(peer),
                            pingNote: _pingNotes[_peerKey(peer)],
                            onPing:
                                widget.capabilities.contains(
                                  NodeCapability.ping,
                                )
                                ? () => _pingPeer(peer)
                                : null,
                            onSetExit:
                                !widget._showExitControls ||
                                    widget.onSetExitNode == null
                                ? null
                                : (target) async {
                                    if (!mounted || !widget._showExitControls) {
                                      return;
                                    }
                                    final trimmed = target?.trim() ?? '';
                                    if (trimmed.isNotEmpty &&
                                        isSelfExitNodeStatus(widget.status)) {
                                      await showSelfExitConflictDialog(
                                        context,
                                        attemptedExitNode: trimmed,
                                      );
                                      return;
                                    }
                                    await widget.onSetExitNode?.call(target);
                                  },
                          ),
                        ],
                      ],
                    ),
                  );
                },
              ),
            if (filtered.length > _visibleLimit)
              Wrap(
                alignment: WrapAlignment.spaceBetween,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  Text(
                    '${tr(context, 'Devices shown')}: $_visibleLimit / ${filtered.length}',
                  ),
                  OutlinedButton(
                    onPressed: () => setState(() => _visibleLimit += 50),
                    style: compactCockpitButtonStyle(context),
                    child: Text(tr(context, 'Show more')),
                  ),
                ],
              ),
          ],
        ),
        if (selfOnline)
          CockpitSectionCard(
            icon: Icons.alt_route_rounded,
            title: 'Smart mesh routing table',
            trailing: Wrap(
              spacing: 10,
              runSpacing: 4,
              children: [
                CockpitStatusPill(
                  label:
                      '${tr(context, 'Relayed frames')}: ${widget.mesh?['peerRelayedFrames'] ?? status?['peerRelayedFrames'] ?? '—'}',
                  tone: PillTone.ok,
                  dot: true,
                  compact: true,
                ),
                CockpitStatusPill(
                  label:
                      '${tr(context, 'Relay volume')}: ${relayedBytes == null ? '—' : formatBytesCompact(relayedBytes)}',
                  tone: PillTone.info,
                  dot: true,
                  compact: true,
                ),
              ],
            ),
            children: [
              if (routedPeers.isEmpty) Text(tr(context, 'No active routes')),
              for (final peer in routedPeers)
                _SmartRouteRow(peer, '${status?['selfName'] ?? '—'}'),
            ],
          ),
        if (selfOnline)
          CockpitSectionCard(
            padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 12),
            spacing: 4,
            icon: Icons.devices_outlined,
            title: 'Network status',
            trailing: widget.onManageNetwork == null
                ? null
                : ManageNetworkButton(onPressed: widget.onManageNetwork),
            children: [
              KeyValueRow(
                label: widget.onManageNetwork == null
                    ? 'This device'
                    : 'Local network owner',
                value: localDevice.isEmpty ? '—' : localDevice,
                compact: true,
              ),
              if (center != null)
                KeyValueRow(
                  label: 'Center connection',
                  value:
                      '${center.origin.authority} · ${tr(context, centerRelayStatusLabel(center))}',
                  compact: true,
                ),
            ],
          ),
      ],
    );
  }

  Widget _buildTableHeader(
    BuildContext context,
    CockpitPalette p,
    bool showTransport,
  ) {
    final style = Theme.of(context).textTheme.labelMedium
        ?.copyWith(color: p.muted, fontWeight: FontWeight.w700);
    return ColoredBox(
      color: p.cardSubtle,
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 11, vertical: 9),
        child: _PeerTableCells(
          node: Text(tr(context, 'Nodes'), style: style),
          tags: Text(tr(context, 'Tags'), style: style),
          address: Text(tr(context, 'Virtual address'), style: style),
          path: Text(tr(context, 'Current path'), style: style),
          transport: showTransport
              ? Text(tr(context, 'Direct link lock'), style: style)
              : null,
          latency: Text(tr(context, 'Latency / loss'), style: style),
          traffic: Text(tr(context, 'Receive / send traffic'), style: style),
          actions: Text(tr(context, 'Actions'), style: style),
        ),
      ),
    );
  }
}

class _SmartRouteRow extends StatelessWidget {
  const _SmartRouteRow(this.peer, this.selfName);

  final Json peer;
  final String selfName;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final text = Theme.of(context).textTheme;
    final name = '${peer['name'] ?? '—'}';
    final reportedHops = rows(peer['pathHops']);
    final hops = switch (peerPathKind(peer)) {
      'direct' => [selfName, name],
      'relay' => [selfName, tr(context, 'Center relay'), name],
      'mesh' when reportedHops.isNotEmpty => [
        '${reportedHops.first['from'] ?? selfName}',
        for (final hop in reportedHops) '${hop['to'] ?? '—'}',
      ],
      _ =>
        '${peer['meshHops'] ?? ''}'
            .split('->')
            .map((hop) => hop.trim())
            .where((hop) => hop.isNotEmpty)
            .toList(),
    };
    final rtt = peer['rttMillis'];
    final punch = switch (peer['online'] == true ? peer['udpPunch'] : null) {
      'probing' => ('Punching', PillTone.info),
      'verified' => ('Punched', PillTone.ok),
      'unconfirmed' => ('Punch timeout', PillTone.neutral),
      _ => null,
    };
    final target = Row(
      mainAxisSize: MainAxisSize.min,
      spacing: 8,
      children: [
        const RecordIcon(Icons.dns_outlined),
        Flexible(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            spacing: 2,
            children: [
              Wrap(
                spacing: 6,
                runSpacing: 4,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  Text(
                    name,
                    style: text.bodySmall?.copyWith(
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                  if (punch case (final label, final tone))
                    CockpitStatusPill(
                      label: tr(context, label),
                      tone: tone,
                      compact: true,
                    ),
                ],
              ),
              Text(
                '${peer['ipv4'] ?? '—'} · ${peer['activePath'] ?? '—'}',
                style: text.bodySmall?.copyWith(color: p.muted),
              ),
            ],
          ),
        ),
      ],
    );
    final chain = Wrap(
      spacing: 7,
      runSpacing: 4,
      crossAxisAlignment: WrapCrossAlignment.center,
      children: [
        if (hops.isEmpty) const Text('—'),
        for (final (index, hop) in hops.indexed) ...[
          if (index > 0) Text('→', style: TextStyle(color: p.muted)),
          CockpitStatusPill(
            label: hop,
            tone: index == hops.length - 1 ? PillTone.info : PillTone.ok,
            compact: true,
            dot: true,
          ),
        ],
      ],
    );
    final latency = Text(
      rtt is num && rtt.isFinite && rtt > 0
          ? '${rtt.toStringAsFixed(1)} ms'
          : '—',
      style: text.bodySmall?.copyWith(
        color: p.ink,
        fontWeight: FontWeight.w700,
      ),
      textAlign: TextAlign.end,
    );
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 11, vertical: 9),
      decoration: BoxDecoration(
        border: Border.all(color: p.border),
        borderRadius: BorderRadius.circular(10),
      ),
      child: LayoutBuilder(
        builder: (context, box) => box.maxWidth >= 650
            ? Row(
                spacing: 10,
                children: [
                  Expanded(flex: 3, child: target),
                  Expanded(flex: 6, child: chain),
                  Expanded(child: latency),
                ],
              )
            : Wrap(
                spacing: 12,
                runSpacing: 6,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [target, chain, latency],
              ),
      ),
    );
  }
}
