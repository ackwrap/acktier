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
import 'peer_relay_control.dart';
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
        CockpitResponsiveGrid(
          minItemWidth: 178,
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
        CockpitSectionCard(
          icon: Icons.hub_outlined,
          title: 'Nodes and path status',
          spacing: 10,
          trailing: Wrap(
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
                onSelected: (v) => setState(() {
                  _filter = v;
                  _visibleLimit = 30;
                }),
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
                  final wideTable = box.maxWidth >= 850 * scale;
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
                            currentExit: '${widget.status?['exitNode'] ?? ''}',
                            pinging: _pingingKey == _peerKey(peer),
                            pingNote: _pingNotes[_peerKey(peer)],
                            onPing:
                                widget.capabilities.contains(
                                  NodeCapability.ping,
                                )
                                ? () => _pingPeer(peer)
                                : null,
                            onSetExit: widget.onSetExitNode,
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
    final target = Row(
      mainAxisSize: MainAxisSize.min,
      spacing: 8,
      children: [
        const RecordIcon(Icons.dns_outlined),
        Flexible(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                name,
                style: text.bodySmall?.copyWith(fontWeight: FontWeight.w700),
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

String _peerKey(Json peer) =>
    '${peer['nodePublicKey'] ?? peer['nodeKey'] ?? peer['ipv4'] ?? peer['name']}';

class _PeerTableCells extends StatelessWidget {
  const _PeerTableCells({
    required this.node,
    required this.address,
    required this.path,
    required this.transport,
    required this.latency,
    required this.traffic,
    required this.actions,
  });

  final Widget node;
  final Widget address;
  final Widget path;
  final Widget? transport;
  final Widget latency;
  final Widget traffic;
  final Widget actions;

  @override
  Widget build(BuildContext context) => Row(
    spacing: 8,
    children: [
      Expanded(flex: 18, child: node),
      Expanded(flex: 9, child: address),
      Expanded(flex: 22, child: path),
      if (transport case final control?) Expanded(flex: 11, child: control),
      Expanded(flex: 10, child: latency),
      Expanded(flex: 13, child: traffic),
      SizedBox(width: 174, child: actions),
    ],
  );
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
    required this.showTransport,
    this.transportControl,
    this.relayControl,
  });

  final Json peer;
  final bool wide;
  final String currentExit;
  final bool pinging;
  final String? pingNote;
  final VoidCallback? onPing;
  final Future<void> Function(String)? onSetExit;
  final Widget? transportControl;
  final Widget? relayControl;
  final bool showTransport;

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
    final latencyLabel =
        '${rtt > 0 ? '${rtt.toStringAsFixed(1)} ms' : '—'}'
        ' / ${loss == null ? '—' : '${(loss * 100).toStringAsFixed(1)}%'}';
    final rx = (peer['rxBytes'] as num?)?.toInt();
    final tx = (peer['txBytes'] as num?)?.toInt();
    final routes = (peer['approvedRoutes'] as List? ?? const [])
        .map((e) => '$e')
        .toList();
    final canExit = routes.contains('0.0.0.0/0') || routes.contains('::/0');
    final isCurrentExit =
        currentExit.isNotEmpty &&
        [name, ip, peer['ipv6'], peer['nodePublicKey']].contains(currentExit);

    final devIcon = os.contains('darwin') || name.contains('mac')
        ? Icons.laptop_mac_rounded
        : (name.contains('gw') || name.contains('router')
              ? Icons.router_rounded
              : Icons.dns_rounded);

    final pathLabel = !online
        ? tr(context, 'Offline')
        : switch (path) {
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
    final pathMeta = '${peer['directAddr'] ?? peer['meshHops'] ?? ''}'
        .replaceAll(RegExp(r'\s*->\s*'), ' → ');
    final transport =
        transportControl ??
        (path == 'peer-relay'
            ? Align(
                alignment: AlignmentDirectional.centerStart,
                child: Tooltip(
                  message: tr(context, 'Configure each hop on its two nodes.'),
                  child: CockpitStatusPill(
                    label: tr(context, 'Per hop'),
                    tone: PillTone.info,
                    compact: true,
                  ),
                ),
              )
            : const Text('—'));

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
                    style: Theme.of(context).textTheme.bodySmall
                        ?.copyWith(fontWeight: FontWeight.w700),
                  ),
                  if (peer['canRelay'] == true)
                    Text(
                      '· Relay',
                      style: TextStyle(color: p.ok, fontSize: 11),
                    ),
                  if (isCurrentExit)
                    CockpitStatusPill(
                      label: 'EXIT',
                      tone: PillTone.ok,
                      compact: true,
                    ),
                ],
              ),
              if (!wide)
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
        if (!wide && routes.isNotEmpty)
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
          online ? latencyLabel : '—',
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: TextStyle(
            fontSize: 12.2,
            fontWeight: FontWeight.w700,
            color: rttColor,
            fontFeatures: const [FontFeature.tabularFigures()],
          ),
        ),
        if (!wide && online && rtt > 0)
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

    final trafficCell = wide
        ? Text(
            '${rx == null ? '—' : formatBytesCompact(rx)} / ${tx == null ? '—' : formatBytesCompact(tx)}',
            style: Theme.of(context).textTheme.bodySmall,
          )
        : Column(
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
      alignment: wide ? WrapAlignment.start : WrapAlignment.end,
      spacing: 6,
      runSpacing: 4,
      children: [
        if (onPing != null)
          OutlinedButton(
            onPressed: online && !pinging ? onPing : null,
            style: compactCockpitButtonStyle(context),
            child: Text(pinging ? '…' : 'Ping'),
          ),
        ?relayControl,
        if (onSetExit case final setExit?)
          OutlinedButton(
            onPressed: isCurrentExit
                ? () => setExit('')
                : (online && canExit ? () => setExit(name) : null),
            style: compactCockpitButtonStyle(context).copyWith(
              foregroundColor: isCurrentExit
                  ? WidgetStatePropertyAll(p.danger)
                  : null,
            ),
            child: Text(
              tr(
                context,
                isCurrentExit ? 'Clear exit node' : 'Set as exit node',
              ),
            ),
          ),
      ],
    );

    if (wide) {
      return ColoredBox(
        color: isCurrentExit ? p.ok.withValues(alpha: .07) : Colors.transparent,
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 11, vertical: 8),
          child: _PeerTableCells(
            node: nodeCell,
            address: ipCell,
            path: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              spacing: 4,
              children: [
                pathPill,
                if (pathMeta.isNotEmpty)
                  Tooltip(
                    message: pathMeta,
                    child: Text(
                      pathMeta,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: Theme.of(context).textTheme.bodySmall
                          ?.copyWith(color: p.muted),
                    ),
                  ),
              ],
            ),
            transport: showTransport ? transport : null,
            latency: rttCell,
            traffic: trafficCell,
            actions: actions,
          ),
        ),
      );
    }

    return Padding(
      padding: const EdgeInsets.symmetric(horizontal: 11, vertical: 10),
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
          if (showTransport)
            Align(
              alignment: AlignmentDirectional.centerStart,
              child: transport,
            ),
          if (pathMeta.isNotEmpty) Text(pathMeta),
          Wrap(
            alignment: WrapAlignment.spaceBetween,
            crossAxisAlignment: WrapCrossAlignment.center,
            spacing: 12,
            runSpacing: 6,
            children: [ipCell, rttCell, trafficCell],
          ),
          if (onPing != null || relayControl != null || onSetExit != null)
            actions,
        ],
      ),
    );
  }
}
