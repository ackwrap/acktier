import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import '../services/local_node.dart';
import '../services/node_backend.dart';
import 'cockpit_controls.dart';
import 'cockpit_widgets.dart';
import 'device_labels.dart';
import 'local_node_overview.dart';
import 'peer_transport_control.dart';
import 'shared.dart';
import 'theme.dart';
import 'topology_preview.dart';

class LocalNodePeersTab extends StatefulWidget {
  const LocalNodePeersTab({
    super.key,
    required this.status,
    required this.mesh,
    required this.client,
    required this.onRefresh,
    this.onSetExitNode,
    this.capabilities = desktopNodeCapabilities,
    this.onManageNetwork,
    this.updateLabel,
  });

  final Json? status;
  final Json? mesh;
  final LocalNodeBackend client;
  final Set<NodeCapability> capabilities;
  final VoidCallback onRefresh;
  final Future<void> Function(String exitNode)? onSetExitNode;
  final VoidCallback? onManageNetwork;
  final String? updateLabel;

  @override
  State<LocalNodePeersTab> createState() => _LocalNodePeersTabState();
}

class _LocalNodePeersTabState extends State<LocalNodePeersTab> {
  String _query = '';
  String _filter = 'all';
  final Map<String, String> _pingNotes = {};
  String? _pingingKey;

  Future<void> _pingPeer(Json peer) async {
    final target = '${peer['ipv4'] ?? peer['name'] ?? ''}'.trim();
    final key = '${peer['nodeKey'] ?? target}';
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

  String _pathKind(Json peer) {
    if (peer['online'] != true) return 'offline';
    final path = '${peer['activePath'] ?? ''}';
    if (path.startsWith('direct')) return 'direct';
    if (path == 'peer-relay') return 'mesh';
    return path == 'relay' ? 'relay' : 'idle';
  }

  Widget? _transportControl(Json peer, Json? status) {
    if (!hasCenterAuthorization(status) ||
        isRelayedPeerPath(peer['activePath'])) {
      return null;
    }
    final key = peer['nodePublicKey'];
    final current = peer['peerTransport'];
    if (key is! String || key.isEmpty || current is! String) return null;
    return PeerTransportControl(
      current: current,
      listeners: status?['activeProtocols'],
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
    final directCount = online.where((x) => _pathKind(x) == 'direct').length;
    final meshCount = online.where((x) => _pathKind(x) == 'mesh').length;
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

    final q = _query.trim().toLowerCase();
    final filtered = peers
        .where((peer) {
          if (_filter != 'all' && _pathKind(peer) != _filter) return false;
          if (q.isEmpty) return true;
          final hay =
              '${peer['name'] ?? ''} ${peer['hostname'] ?? ''} ${peer['ipv4'] ?? ''} ${peer['ipv6'] ?? ''} ${peer['activePath'] ?? ''}'
                  .toLowerCase();
          return hay.contains(q);
        })
        .toList(growable: false);

    final routes = _buildSmartRoutes(widget.mesh);

    return AppPage(
      children: [
        CockpitResponsiveGrid(
          minItemWidth: 200,
          maxColumns: 4,
          children: [
            CockpitKpiCard(
              icon: Icons.layers_outlined,
              label: tr(context, 'Online mesh nodes'),
              value: selfOnline
                  ? '${online.length + 1} / ${peers.length + 1}'
                  : '—',
              tone: selfOnline ? PillTone.ok : PillTone.neutral,
              badge: switch (widget.updateLabel) {
                final label? => CockpitStatusPill(
                  label: tr(context, label),
                  tone: PillTone.ok,
                  compact: true,
                  dot: true,
                ),
                null => null,
              },
              subtitle: selfOnline
                  ? '${peers.length - online.length} ${tr(context, 'Offline')}'
                  : null,
            ),
            CockpitKpiCard(
              icon: Icons.link_rounded,
              label: tr(context, 'Direct nodes'),
              value: daemonAvailable ? '$directCount' : '—',
              tone: PillTone.ok,
              subtitle: online.isEmpty
                  ? null
                  : '${tr(context, 'Of online')} $directPct%',
            ),
            CockpitKpiCard(
              icon: Icons.account_tree_outlined,
              label: tr(context, 'Multi-hop nodes'),
              value: daemonAvailable ? '$meshCount' : '—',
              tone: PillTone.info,
              subtitle: online.isEmpty
                  ? null
                  : '${tr(context, 'Of online')} $meshPct%',
            ),
            CockpitKpiCard(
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
        if (selfOnline)
          Card(
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 12),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  CockpitPanelHeader(
                    icon: Icons.devices_outlined,
                    title: 'Network status',
                    trailing: widget.onManageNetwork == null
                        ? null
                        : ManageNetworkButton(
                            onPressed: widget.onManageNetwork,
                          ),
                  ),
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
            ),
          ),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(18),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 14,
              children: [
                Wrap(
                  alignment: WrapAlignment.spaceBetween,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  spacing: 12,
                  runSpacing: 10,
                  children: [
                    Row(
                      mainAxisSize: MainAxisSize.min,
                      spacing: 8,
                      children: [
                        Container(
                          width: 28,
                          height: 28,
                          decoration: BoxDecoration(
                            color: p.teal.withValues(alpha: .12),
                            borderRadius: BorderRadius.circular(8),
                          ),
                          child: Icon(
                            Icons.hub_outlined,
                            size: 16,
                            color: p.teal,
                          ),
                        ),
                        Text(
                          '${tr(context, 'Mesh peer matrix')} (${filtered.length})',
                          style: Theme.of(context).textTheme.titleLarge,
                        ),
                      ],
                    ),
                    Wrap(
                      spacing: 8,
                      runSpacing: 8,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: [
                        CockpitSegmentedBar<String>(
                          compact: true,
                          selected: _filter,
                          options: [
                            (value: 'all', label: tr(context, 'All')),
                            (value: 'direct', label: tr(context, 'Direct')),
                            (value: 'mesh', label: tr(context, 'Multi-hop')),
                            (value: 'relay', label: tr(context, 'Relay')),
                            (value: 'offline', label: tr(context, 'Offline')),
                          ],
                          onSelected: (v) => setState(() => _filter = v),
                        ),
                        CockpitSearchField(
                          value: _query,
                          hint: 'Search by name or address',
                          width: 210,
                          onChanged: (v) => setState(() => _query = v),
                        ),
                        OutlinedButton.icon(
                          onPressed: widget.onRefresh,
                          style: compactCockpitButtonStyle(context),
                          icon: const Icon(Icons.refresh_rounded, size: 15),
                          label: Text(tr(context, 'Refresh')),
                        ),
                      ],
                    ),
                  ],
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
                      final wideTable = box.maxWidth >= 780;
                      return Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [
                          if (wideTable) _buildTableHeader(context, p),
                          for (final peer in filtered) ...[
                            const Divider(height: 1),
                            _PeerMatrixRow(
                              key: ValueKey<String>(
                                '${peer['nodePublicKey'] ?? peer['nodeKey'] ?? peer['name']}',
                              ),
                              peer: peer,
                              transportControl:
                                  widget.capabilities.contains(
                                    NodeCapability.peerTransport,
                                  )
                                  ? _transportControl(peer, status)
                                  : null,
                              wide: wideTable,
                              currentExit:
                                  '${widget.status?['exitNode'] ?? ''}',
                              pinging:
                                  _pingingKey ==
                                  '${peer['nodeKey'] ?? peer['ipv4']}',
                              pingNote:
                                  _pingNotes['${peer['nodeKey'] ?? peer['ipv4']}'],
                              onPing:
                                  widget.capabilities.contains(
                                    NodeCapability.ping,
                                  )
                                  ? () => _pingPeer(peer)
                                  : null,
                              onSetExit: widget.onSetExitNode == null
                                  ? null
                                  : () => widget.onSetExitNode!(
                                      '${peer['name'] ?? peer['ipv4'] ?? ''}',
                                    ),
                            ),
                          ],
                        ],
                      );
                    },
                  ),
              ],
            ),
          ),
        ),
        if (routes.isNotEmpty)
          Card(
            child: Padding(
              padding: const EdgeInsets.all(18),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                spacing: 12,
                children: [
                  const CockpitPanelHeader(
                    icon: Icons.alt_route_rounded,
                    title: 'Smart mesh routing table',
                    subtitle: 'Active Dijkstra direct and peer-relay paths across the overlay.',
                  ),
                  for (final r in routes) ...[
                    const Divider(height: 1),
                    Padding(
                      padding: const EdgeInsets.symmetric(vertical: 9),
                      child: Wrap(
                        alignment: WrapAlignment.spaceBetween,
                        crossAxisAlignment: WrapCrossAlignment.center,
                        spacing: 12,
                        runSpacing: 6,
                        children: [
                          Wrap(
                            spacing: 8,
                            crossAxisAlignment: WrapCrossAlignment.center,
                            children: [
                              CockpitStatusPill(
                                label: r.mode == 'direct'
                                    ? tr(context, 'Direct')
                                    : tr(context, 'Multi-hop'),
                                tone: r.mode == 'direct'
                                    ? PillTone.ok
                                    : PillTone.info,
                                dot: true,
                                compact: true,
                              ),
                              Text(
                                r.hops.join('  →  '),
                                style: const TextStyle(
                                  fontFamily: 'monospace',
                                  fontSize: 12.5,
                                  fontWeight: FontWeight.w600,
                                ),
                              ),
                            ],
                          ),
                          Text(
                            r.rtt > 0
                                ? '${r.ip} · ${r.rtt.toStringAsFixed(1)} ms'
                                : r.ip,
                            style: Theme.of(context).textTheme.bodySmall
                                ?.copyWith(
                                  fontFamily: 'monospace',
                                  color: p.muted,
                                ),
                          ),
                        ],
                      ),
                    ),
                  ],
                ],
              ),
            ),
          ),
      ],
    );
  }

  Widget _buildTableHeader(BuildContext context, CockpitPalette p) {
    final style = Theme.of(context).textTheme.labelMedium
        ?.copyWith(color: p.muted, fontWeight: FontWeight.w700);
    return Padding(
      padding: const EdgeInsets.only(bottom: 8),
      child: Row(
        children: [
          Expanded(flex: 3, child: Text(tr(context, 'Nodes'), style: style)),
          Expanded(
            flex: 3,
            child: Text(tr(context, 'Virtual address'), style: style),
          ),
          Expanded(
            flex: 2,
            child: Text(tr(context, 'Current path'), style: style),
          ),
          Expanded(flex: 2, child: Text(tr(context, 'Latency'), style: style)),
          Expanded(flex: 2, child: Text(tr(context, 'Traffic'), style: style)),
          SizedBox(
            width: 148,
            child: Text(
              tr(context, 'Actions'),
              textAlign: TextAlign.end,
              style: style,
            ),
          ),
        ],
      ),
    );
  }

  List<({String ip, String mode, List<String> hops, double rtt})>
  _buildSmartRoutes(Json? mesh) {
    final raw = (mesh?['routes'] as List? ?? const []).whereType<Json>();
    final out = <({String ip, String mode, List<String> hops, double rtt})>[];
    for (final r in raw) {
      final hops = (r['hopChain'] as List? ?? const [])
          .map((e) => '$e')
          .toList();
      out.add((
        ip: '${r['targetIpv4'] ?? ''}',
        mode: '${r['mode'] ?? '—'}',
        hops: hops,
        rtt: (r['estRttMillis'] as num?)?.toDouble() ?? 0,
      ));
    }
    return out;
  }
}

class _PeerMatrixRow extends StatelessWidget {
  const _PeerMatrixRow({
    super.key,
    required this.peer,
    required this.wide,
    required this.currentExit,
    required this.pinging,
    required this.pingNote,
    required this.onPing,
    required this.onSetExit,
    this.transportControl,
  });

  final Json peer;
  final bool wide;
  final String currentExit;
  final bool pinging;
  final String? pingNote;
  final VoidCallback? onPing;
  final VoidCallback? onSetExit;
  final Widget? transportControl;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final name = '${peer['name'] ?? peer['hostname'] ?? peer['ipv4'] ?? '—'}';
    final os = '${peer['os'] ?? '—'}';
    final ip = '${peer['ipv4'] ?? ''}';
    final online = peer['online'] == true;
    final path = '${peer['activePath'] ?? 'idle'}';
    final rtt = (peer['rttMillis'] as num?)?.toDouble() ?? 0;
    final loss = peer['lossRate'] as num?;
    final latencyLabel = [
      if (rtt > 0) '${rtt.toStringAsFixed(1)} ms',
      if (loss != null) '${(loss * 100).toStringAsFixed(1)}%',
    ].join(' · ');
    final rx = (peer['rxBytes'] as num?)?.toInt();
    final tx = (peer['txBytes'] as num?)?.toInt();
    final routes = (peer['approvedRoutes'] as List? ?? const [])
        .map((e) => '$e')
        .toList();
    final canExit = routes.contains('0.0.0.0/0') || routes.contains('::/0');
    final isCurrentExit = currentExit.isNotEmpty && currentExit == name;

    final devIcon = os.contains('darwin') || name.contains('mac')
        ? Icons.laptop_mac_rounded
        : (name.contains('gw') || name.contains('router')
              ? Icons.router_rounded
              : Icons.dns_rounded);

    final pathLabel = !online
        ? tr(context, 'Offline')
        : switch (path) {
            'direct-hy2' => 'Hysteria 2',
            'direct-udp' => 'UDP Direct',
            'direct-anytls' => 'AnyTLS',
            'direct-tcp' => 'TCP Direct',
            'peer-relay' => tr(context, 'Multi-hop'),
            'relay' => tr(context, 'Relay'),
            _ when path.startsWith('unavailable-') => unavailablePeerTransport(
              context,
              path,
            ),
            _ => path,
          };
    final pathTone = !online
        ? PillTone.neutral
        : (path.startsWith('direct')
              ? PillTone.ok
              : (path == 'peer-relay' ? PillTone.info : PillTone.warn));
    final pathPill = CockpitStatusPill(
      label: pathLabel,
      tone: pathTone,
      dot: true,
      compact: true,
    );
    final hops = peer['meshHops'];
    final guidance = path == 'peer-relay'
        ? Text(
            [
              if (hops is String && hops.isNotEmpty) hops.replaceAll('->', '→'),
              tr(context, 'Configure each hop on its two nodes.'),
            ].join('\n'),
            style: Theme.of(context).textTheme.bodySmall,
          )
        : null;

    final nodeCell = Row(
      spacing: 10,
      children: [
        RecordIcon(devIcon),
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            spacing: 2,
            children: [
              Wrap(
                spacing: 6,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  Text(
                    deviceNameWithAlias(peer, name),
                    style: Theme.of(context).textTheme.titleSmall,
                  ),
                  if (isCurrentExit)
                    CockpitStatusPill(
                      label: tr(context, 'Exit node'),
                      tone: PillTone.info,
                      compact: true,
                    ),
                ],
              ),
              Text(
                os,
                style: Theme.of(context).textTheme.bodySmall
                    ?.copyWith(fontSize: 11.5, color: p.muted),
              ),
            ],
          ),
        ),
      ],
    );

    final ipCell = Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      spacing: 3,
      children: [
        InkWell(
          onTap: ip.isEmpty
              ? null
              : () async {
                  await Clipboard.setData(ClipboardData(text: ip));
                  if (context.mounted) showNotice(context, 'Copied');
                },
          child: Text(
            ip.isEmpty ? '—' : ip,
            style: const TextStyle(
              fontFamily: 'monospace',
              fontSize: 12.8,
              fontWeight: FontWeight.w600,
            ),
          ),
        ),
        if (routes.isNotEmpty)
          Wrap(
            spacing: 4,
            runSpacing: 3,
            children: [
              for (final rt in routes.take(2))
                Container(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 6,
                    vertical: 1,
                  ),
                  decoration: BoxDecoration(
                    color: p.cardSubtle,
                    borderRadius: BorderRadius.circular(5),
                    border: Border.all(color: p.border),
                  ),
                  child: Text(
                    rt,
                    style: const TextStyle(
                      fontFamily: 'monospace',
                      fontSize: 10.5,
                    ),
                  ),
                ),
            ],
          ),
      ],
    );

    final rttColor = !online || rtt <= 0
        ? p.muted
        : (rtt < 80 ? p.ok : (rtt < 220 ? p.warn : p.danger));

    final rttCell = Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      spacing: 4,
      children: [
        Text(
          online && latencyLabel.isNotEmpty ? latencyLabel : '—',
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: TextStyle(
            fontSize: 12.2,
            fontWeight: FontWeight.w700,
            color: rttColor,
            fontFeatures: const [FontFeature.tabularFigures()],
          ),
        ),
        if (online && rtt > 0)
          ClipRRect(
            borderRadius: BorderRadius.circular(2),
            child: LinearProgressIndicator(
              value: (1.0 - (rtt / 300.0)).clamp(0.15, 1.0),
              minHeight: 4,
              backgroundColor: p.border,
              color: rttColor,
            ),
          ),
        if (pingNote case final note?) LastPeerPing(result: note),
      ],
    );

    final trafficCell = Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      spacing: 2,
      children: [
        Text(
          '↓ ${rx == null ? '—' : formatBytesCompact(rx)}',
          style: TextStyle(
            fontSize: 12,
            color: p.ok,
            fontWeight: FontWeight.w600,
            fontFeatures: const [FontFeature.tabularFigures()],
          ),
        ),
        Text(
          '↑ ${tx == null ? '—' : formatBytesCompact(tx)}',
          style: TextStyle(
            fontSize: 11.5,
            color: p.muted,
            fontFeatures: const [FontFeature.tabularFigures()],
          ),
        ),
      ],
    );

    final actions = Wrap(
      alignment: WrapAlignment.end,
      spacing: 6,
      children: [
        if (onPing != null)
          OutlinedButton(
            onPressed: pinging ? null : onPing,
            style: compactCockpitButtonStyle(context),
            child: Text(pinging ? '…' : 'Ping'),
          ),
        if (onSetExit != null && canExit && !isCurrentExit)
          TextButton(
            onPressed: onSetExit,
            style: compactCockpitButtonStyle(context),
            child: Text(tr(context, 'Use exit')),
          ),
      ],
    );

    if (wide) {
      return Padding(
        padding: const EdgeInsets.symmetric(vertical: 10),
        child: Row(
          children: [
            Expanded(flex: 3, child: nodeCell),
            Expanded(flex: 3, child: ipCell),
            Expanded(
              flex: 2,
              child: Padding(
                padding: const EdgeInsetsDirectional.only(end: 12),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  spacing: 6,
                  children: [pathPill, ?transportControl, ?guidance],
                ),
              ),
            ),
            Expanded(
              flex: 2,
              child: Padding(
                padding: const EdgeInsetsDirectional.only(end: 14),
                child: rttCell,
              ),
            ),
            Expanded(flex: 2, child: trafficCell),
            SizedBox(width: 148, child: actions),
          ],
        ),
      );
    }

    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 10),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        spacing: 8,
        children: [
          Row(
            children: [
              Expanded(child: nodeCell),
              pathPill,
            ],
          ),
          if (transportControl case final control?)
            Align(alignment: AlignmentDirectional.centerStart, child: control),
          ?guidance,
          Wrap(
            alignment: WrapAlignment.spaceBetween,
            crossAxisAlignment: WrapCrossAlignment.center,
            spacing: 12,
            runSpacing: 6,
            children: [ipCell, rttCell, trafficCell, actions],
          ),
        ],
      ),
    );
  }
}
