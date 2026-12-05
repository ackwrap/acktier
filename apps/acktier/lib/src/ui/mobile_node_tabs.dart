import 'dart:math' as math;

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import '../services/local_node.dart';
import '../services/node_backend.dart';
import '../services/transport_listeners.dart';
import 'cockpit_controls.dart';
import 'cockpit_widgets.dart';
import 'device_labels.dart';
import 'local_node_enrollment.dart';
import 'local_node_overview.dart';
import 'nat_labels.dart';
import 'peer_transport_control.dart';
import 'shared.dart';
import 'theme.dart';
import 'topology_preview.dart' show pathTelemetry;
import 'transport_listeners_panel.dart';

class MobilePeersTab extends StatefulWidget {
  const MobilePeersTab({
    super.key,
    required this.authorized,
    required this.nodeStatus,
    required this.bridge,
    required this.onRefresh,
    this.onOpenPolicy,
    this.capabilities = mobileNodeCapabilities,
  });

  final bool authorized;
  final Json? nodeStatus;
  final MobileNodeBackend bridge;
  final Set<NodeCapability> capabilities;
  final VoidCallback onRefresh;
  final VoidCallback? onOpenPolicy;

  @override
  State<MobilePeersTab> createState() => _MobilePeersTabState();
}

class _MobilePeersTabState extends State<MobilePeersTab> {
  String _filter = 'all';
  String _query = '';
  String? _pingingKey;
  final Map<String, String> _pingNotes = {};

  String _pathKind(Json peer) {
    if (peer['online'] != true) return 'offline';
    final path = '${peer['activePath'] ?? ''}';
    if (path.startsWith('direct')) return 'direct';
    if (path == 'peer-relay') return 'mesh';
    return path == 'relay' ? 'relay' : 'idle';
  }

  Future<void> _ping(Json peer) async {
    final target = '${peer['ipv4'] ?? peer['name'] ?? ''}'.trim();
    final key = '${peer['nodeKey'] ?? target}';
    if (target.isEmpty || _pingingKey != null) return;
    setState(() => _pingingKey = key);
    try {
      final reply = await widget.bridge.rpc('ping', {'target': target});
      if (!mounted) return;
      final res = reply.data;
      if (res is Json) {
        final rtt = (res['rttMillis'] as num?)?.toDouble();
        final via = '${res['via'] ?? '—'}';
        setState(
          () => _pingNotes[key] =
              '$via · ${rtt == null ? '—' : '${rtt.toStringAsFixed(1)} ms'}',
        );
      }
    } catch (error) {
      if (mounted) {
        setState(() => _pingNotes[key] = describeFailure(context, error));
      }
    } finally {
      if (mounted) setState(() => _pingingKey = null);
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    if (!widget.authorized || widget.nodeStatus == null) {
      return AppPage(
        children: [
          Card(
            child: Padding(
              padding: const EdgeInsets.all(18),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                spacing: 10,
                children: [
                  const CockpitPanelHeader(
                    icon: Icons.devices_outlined,
                    title: 'Nodes',
                    subtitle: 'Connect the VPN to view online mesh peers, paths, and latency.',
                  ),
                  if (widget.onOpenPolicy != null)
                    Align(
                      alignment: AlignmentDirectional.centerStart,
                      child: ManageNetworkButton(
                        onPressed: widget.onOpenPolicy,
                      ),
                    ),
                ],
              ),
            ),
          ),
        ],
      );
    }

    final peers = (widget.nodeStatus?['peers'] as List? ?? const [])
        .whereType<Json>()
        .toList(growable: false);
    final online = peers.where((e) => e['online'] == true).toList();
    final direct = online.where((e) => _pathKind(e) == 'direct').length;
    final multiHop = online.where((e) => _pathKind(e) == 'mesh').length;
    final q = _query.trim().toLowerCase();
    final filtered = peers
        .where((peer) {
          if (_filter != 'all' && _pathKind(peer) != _filter) return false;
          if (q.isEmpty) return true;
          final hay =
              '${peer['name'] ?? ''} ${peer['hostname'] ?? ''} ${peer['ipv4'] ?? ''} ${peer['ipv6'] ?? ''}'
                  .toLowerCase();
          return hay.contains(q);
        })
        .toList(growable: false);

    return AppPage(
      children: [
        CockpitResponsiveGrid(
          minItemWidth: 150,
          maxColumns: 3,
          children: [
            CockpitKpiCard(
              icon: Icons.layers_outlined,
              label: tr(context, 'Online mesh nodes'),
              value: '${online.length + 1} / ${peers.length + 1}',
              tone: PillTone.ok,
            ),
            CockpitKpiCard(
              icon: Icons.link_rounded,
              label: tr(context, 'Direct nodes'),
              value: '$direct',
              tone: PillTone.ok,
            ),
            CockpitKpiCard(
              icon: Icons.account_tree_outlined,
              label: tr(context, 'Multi-hop nodes'),
              value: '$multiHop',
              tone: PillTone.info,
            ),
          ],
        ),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 12,
              children: [
                Wrap(
                  alignment: WrapAlignment.spaceBetween,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  spacing: 8,
                  runSpacing: 8,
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
                        onSelected: (v) => setState(() => _filter = v),
                      ),
                    ),
                    CockpitSearchField(
                      value: _query,
                      hint: 'Search by name or address',
                      width: 220,
                      onChanged: (v) => setState(() => _query = v),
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
                  for (final peer in filtered) ...[
                    const Divider(height: 1),
                    _MobilePeerTile(
                      key: ValueKey(peer['nodePublicKey'] ?? peer['nodeKey']),
                      peer: peer,
                      pinging:
                          _pingingKey == '${peer['nodeKey'] ?? peer['ipv4']}',
                      pingNote:
                          _pingNotes['${peer['nodeKey'] ?? peer['ipv4']}'],
                      onPing: widget.capabilities.contains(NodeCapability.ping)
                          ? () => _ping(peer)
                          : null,
                      transportControl: switch ((
                        peer['nodePublicKey'],
                        peer['peerTransport'],
                      )) {
                        (final String key, final String current)
                            when widget.capabilities.contains(
                                  NodeCapability.peerTransport,
                                ) &&
                                !isRelayedPeerPath(peer['activePath']) =>
                          PeerTransportControl(
                            current: current,
                            listeners: widget.nodeStatus?['activeProtocols'],
                            onSelected: (protocol) async {
                              await widget.bridge.rpc('setPeerTransport', {
                                'target': key,
                                'peerTransport': protocol,
                              });
                              if (mounted) widget.onRefresh();
                            },
                          ),
                        _ => null,
                      },
                      palette: p,
                    ),
                  ],
              ],
            ),
          ),
        ),
      ],
    );
  }
}

class _MobilePeerTile extends StatelessWidget {
  const _MobilePeerTile({
    super.key,
    required this.peer,
    required this.pinging,
    required this.pingNote,
    required this.onPing,
    required this.palette,
    this.transportControl,
  });

  final Json peer;
  final bool pinging;
  final String? pingNote;
  final VoidCallback? onPing;
  final CockpitPalette palette;
  final Widget? transportControl;

  @override
  Widget build(BuildContext context) {
    final name = deviceNameWithAlias(
      peer,
      '${peer['name'] ?? peer['hostname'] ?? peer['ipv4'] ?? '—'}',
    );
    final ip = '${peer['ipv4'] ?? ''}';
    final online = peer['online'] == true;
    final path = '${peer['activePath'] ?? 'idle'}';
    final rtt = (peer['rttMillis'] as num?)?.toDouble() ?? 0;
    final rx = (peer['rxBytes'] as num?)?.toInt();
    final tx = (peer['txBytes'] as num?)?.toInt();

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
    final tone = !online
        ? PillTone.neutral
        : (path.startsWith('direct')
              ? PillTone.ok
              : (path == 'peer-relay' ? PillTone.info : PillTone.warn));

    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 8),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        spacing: 8,
        children: [
          Row(
            children: [
              const RecordIcon(Icons.devices_outlined),
              const SizedBox(width: 10),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(name, style: Theme.of(context).textTheme.titleSmall),
                    if (ip.isNotEmpty)
                      InkWell(
                        onTap: () async {
                          await Clipboard.setData(ClipboardData(text: ip));
                          if (context.mounted) showNotice(context, 'Copied');
                        },
                        child: Text(
                          ip,
                          style: const TextStyle(
                            fontFamily: 'monospace',
                            fontSize: 12.5,
                          ),
                        ),
                      ),
                  ],
                ),
              ),
              CockpitStatusPill(
                label: pathLabel,
                tone: tone,
                dot: true,
                compact: true,
              ),
            ],
          ),
          Wrap(
            alignment: WrapAlignment.spaceBetween,
            crossAxisAlignment: WrapCrossAlignment.center,
            spacing: 10,
            runSpacing: 6,
            children: [
              Text(
                online && rtt > 0 ? '${rtt.toStringAsFixed(1)} ms' : '—',
                style: TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w700,
                  color: palette.ink,
                ),
              ),
              Text(
                '↓ ${rx == null ? '—' : formatBytesCompact(rx)} · ↑ ${tx == null ? '—' : formatBytesCompact(tx)}',
                style: TextStyle(fontSize: 12, color: palette.muted),
              ),
              if (onPing != null)
                OutlinedButton(
                  onPressed: pinging || !online ? null : onPing,
                  style: compactCockpitButtonStyle(context),
                  child: Text(pinging ? '…' : 'Ping'),
                ),
            ],
          ),
          if (transportControl case final control?)
            Align(alignment: AlignmentDirectional.centerStart, child: control),
          if (path == 'peer-relay')
            Text(
              [
                if (peer['meshHops'] case final String hops
                    when hops.isNotEmpty)
                  hops.replaceAll('->', '→'),
                tr(context, 'Configure each hop on its two nodes.'),
              ].join('\n'),
              style: Theme.of(context).textTheme.bodySmall,
            ),
          if (peer['lossRate'] case final num loss
              when online && path.startsWith('direct-'))
            Text(
              '${tr(context, 'Probe loss')}: ${(loss * 100).toStringAsFixed(1)}%',
              style: Theme.of(context).textTheme.bodySmall,
            ),
          if (online)
            for (final metric in pathTelemetry)
              if (metric.format(peer[metric.key]) case final value?)
                Text(
                  '${tr(context, metric.label)}: $value',
                  style: Theme.of(context).textTheme.bodySmall,
                ),
          if (pingNote case final note?) LastPeerPing(result: note),
        ],
      ),
    );
  }
}

class MobileDiagnosticsTab extends StatefulWidget {
  const MobileDiagnosticsTab({
    super.key,
    required this.authorized,
    required this.nodeStatus,
    required this.bridge,
    required this.onRefresh,
    this.capabilities = mobileNodeCapabilities,
  });

  final bool authorized;
  final Json? nodeStatus;
  final MobileNodeBackend bridge;
  final Set<NodeCapability> capabilities;
  final VoidCallback onRefresh;

  @override
  State<MobileDiagnosticsTab> createState() => _MobileDiagnosticsTabState();
}

class _MobileDiagnosticsTabState extends State<MobileDiagnosticsTab> {
  final _pingTarget = TextEditingController();
  final _dnsQuery = TextEditingController();
  Json? _dnsResult;
  final List<({String name, double rtt, String via})> _pings = [];
  Object? _error;
  bool _busy = false;

  @override
  void dispose() {
    _pingTarget.dispose();
    _dnsQuery.dispose();
    super.dispose();
  }

  Future<void> _run(Future<void> Function() task) async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await task();
    } catch (error) {
      if (mounted) setState(() => _error = error);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final st = widget.authorized ? widget.nodeStatus : null;
    final onlinePeers = (st?['peers'] as List? ?? const [])
        .whereType<Json>()
        .where((e) => e['online'] == true)
        .toList(growable: false);
    final natMap = st?['nat'] as Map?;
    final natLabel = natTypeLabel(context, natMap);
    final relayRtt = (st?['centerRelayRttMs'] as num?)?.toDouble();
    final relayConnected = st?['relayConnected'] == true;

    return AppPage(
      children: [
        if (_busy) const LinearProgressIndicator(),
        if (_error case final error?) FailureText(error),
        CockpitResponsiveGrid(
          minItemWidth: 150,
          maxColumns: 3,
          children: [
            CockpitKpiCard(
              icon: Icons.monitor_heart_outlined,
              label: tr(context, 'Center relay'),
              value: tr(
                context,
                widget.authorized
                    ? (relayConnected ? 'Connected' : 'Offline')
                    : 'Unknown',
              ),
              tone: widget.authorized && relayConnected
                  ? PillTone.ok
                  : PillTone.neutral,
            ),
            CockpitKpiCard(
              icon: Icons.shield_outlined,
              label: tr(context, 'Local IPv4 NAT'),
              value: natLabel,
              tone: PillTone.info,
            ),
            CockpitKpiCard(
              icon: Icons.schedule_rounded,
              label: tr(context, 'Center relay RTT'),
              value: relayRtt != null && relayRtt > 0
                  ? '${relayRtt.toStringAsFixed(1)} ms'
                  : '—',
              tone: relayRtt != null && relayRtt > 0
                  ? PillTone.info
                  : PillTone.neutral,
            ),
          ],
        ),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 12,
              children: [
                CockpitPanelHeader(
                  icon: Icons.radar_rounded,
                  title: 'Network diagnostics',
                  trailing: Wrap(
                    spacing: 8,
                    runSpacing: 6,
                    children: [
                      if (widget.capabilities.contains(NodeCapability.roam))
                        OutlinedButton.icon(
                          onPressed: _busy || !widget.authorized
                              ? null
                              : () => _run(() async {
                                  await widget.bridge.rpc('roam');
                                  if (!context.mounted) return;
                                  showNotice(
                                    context,
                                    'Network roaming triggered',
                                  );
                                  widget.onRefresh();
                                }),
                          style: compactCockpitButtonStyle(context),
                          icon: const Icon(Icons.sync_rounded, size: 15),
                          label: Text(tr(context, 'Roam refresh')),
                        ),
                      if (widget.capabilities.contains(NodeCapability.netCheck))
                        CockpitActionButton(
                          label: tr(context, 'Run NetCheck'),
                          icon: Icons.play_arrow_rounded,
                          compact: true,
                          onPressed: _busy || !widget.authorized
                              ? null
                              : () => _run(() async {
                                  await widget.bridge.rpc('netcheck');
                                  if (mounted && widget.authorized) {
                                    widget.onRefresh();
                                  }
                                }),
                        ),
                    ],
                  ),
                ),
                if (!widget.authorized)
                  Text(
                    tr(
                      context,
                      'Connect the VPN before running live probes or peer pings.',
                    ),
                    style: Theme.of(context).textTheme.bodySmall
                        ?.copyWith(color: p.muted),
                  ),
                if (widget.authorized) ...[
                  KeyValueRow(
                    label: 'UDP mapping',
                    value: natMappingLabel(context, natMap),
                    compact: true,
                  ),
                  KeyValueRow(
                    label: 'UDP inbound filtering',
                    value: natFilteringLabel(context, natMap),
                    compact: true,
                  ),
                  KeyValueRow(
                    label: 'Public endpoint',
                    value: '${natMap?['publicUdpAddr'] ?? '—'}',
                    compact: true,
                    selectable: true,
                  ),
                ],
              ],
            ),
          ),
        ),
        if (widget.capabilities.contains(NodeCapability.ping))
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                spacing: 12,
                children: [
                  const CockpitPanelHeader(
                    icon: Icons.network_ping_rounded,
                    title: 'Peer ping',
                  ),
                  Row(
                    spacing: 8,
                    children: [
                      Expanded(
                        child: TextField(
                          controller: _pingTarget,
                          decoration: InputDecoration(
                            labelText: tr(context, 'Target node name or IP'),
                            hintText: '10.77.0.2',
                          ),
                        ),
                      ),
                      CockpitActionButton(
                        label: 'Ping',
                        icon: Icons.send_rounded,
                        onPressed: _busy || !widget.authorized
                            ? null
                            : () => _run(() async {
                                final target = _pingTarget.text.trim();
                                if (target.isEmpty) return;
                                final reply = await widget.bridge.rpc('ping', {
                                  'target': target,
                                });
                                final data = reply.data;
                                if (mounted && data is Json) {
                                  final rtt =
                                      (data['rttMillis'] as num?)?.toDouble() ??
                                      0;
                                  setState(() {
                                    if (_pings.length >= 6) _pings.removeAt(0);
                                    _pings.add((
                                      name: '${data['targetName'] ?? target}',
                                      rtt: rtt,
                                      via: '${data['via'] ?? '—'}',
                                    ));
                                  });
                                }
                              }),
                      ),
                    ],
                  ),
                  if (onlinePeers.isNotEmpty)
                    Wrap(
                      spacing: 6,
                      runSpacing: 6,
                      children: [
                        for (final peer in onlinePeers.take(5))
                          ActionChip(
                            label: Text('${peer['name'] ?? peer['ipv4']}'),
                            onPressed: () => setState(
                              () => _pingTarget.text =
                                  '${peer['name'] ?? peer['ipv4']}',
                            ),
                          ),
                      ],
                    ),
                  if (_pings.isNotEmpty)
                    Container(
                      padding: const EdgeInsets.all(12),
                      decoration: BoxDecoration(
                        color: p.cardSubtle,
                        borderRadius: BorderRadius.circular(10),
                        border: Border.all(color: p.border),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        spacing: 8,
                        children: [
                          SizedBox(
                            height: 60,
                            child: Row(
                              crossAxisAlignment: CrossAxisAlignment.end,
                              spacing: 8,
                              children: [
                                for (final s in _pings)
                                  Expanded(
                                    child: Container(
                                      height: math.max(
                                        8,
                                        (s.rtt /
                                                _pings
                                                    .map((e) => e.rtt)
                                                    .fold<double>(
                                                      60,
                                                      math.max,
                                                    )) *
                                            48,
                                      ),
                                      decoration: BoxDecoration(
                                        color: p.ok,
                                        borderRadius: BorderRadius.circular(4),
                                      ),
                                    ),
                                  ),
                              ],
                            ),
                          ),
                          Text(
                            '${_pings.last.name} · ${_pings.last.rtt.toStringAsFixed(1)} ms via ${_pings.last.via}',
                            style: TextStyle(
                              fontSize: 12,
                              fontWeight: FontWeight.w700,
                              color: p.ok,
                            ),
                          ),
                        ],
                      ),
                    ),
                ],
              ),
            ),
          ),
        if (widget.capabilities.contains(NodeCapability.dns))
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                spacing: 12,
                children: [
                  const CockpitPanelHeader(
                    icon: Icons.dns_outlined,
                    title: 'MagicDNS lookup',
                  ),
                  Row(
                    spacing: 8,
                    children: [
                      Expanded(
                        child: TextField(
                          controller: _dnsQuery,
                          decoration: InputDecoration(
                            labelText: tr(context, 'Hostname'),
                            hintText: 'edge-hk',
                          ),
                        ),
                      ),
                      FilledButton.icon(
                        onPressed: _busy || !widget.authorized
                            ? null
                            : () => _run(() async {
                                final q = _dnsQuery.text.trim();
                                if (q.isEmpty) return;
                                final reply = await widget.bridge.rpc('dns', {
                                  'target': q,
                                });
                                if (mounted && reply.data is Json) {
                                  setState(
                                    () => _dnsResult = reply.data as Json,
                                  );
                                }
                              }),
                        icon: const Icon(Icons.search_rounded, size: 16),
                        label: Text(tr(context, 'Lookup')),
                      ),
                    ],
                  ),
                  if (_dnsResult case final res?) ...[
                    KeyValueRow(
                      label: 'FQDN',
                      value: '${res['fqdn'] ?? '—'}',
                      compact: true,
                      selectable: true,
                    ),
                    KeyValueRow(
                      label: 'IPv4',
                      value: '${res['ipv4'] ?? '—'}',
                      compact: true,
                      selectable: true,
                    ),
                    KeyValueRow(
                      label: 'IPv6',
                      value: '${res['ipv6'] ?? '—'}',
                      compact: true,
                      selectable: true,
                    ),
                  ],
                ],
              ),
            ),
          ),
      ],
    );
  }
}

class MobileConfigTab extends StatelessWidget {
  const MobileConfigTab({
    super.key,
    required this.busy,
    required this.ready,
    required this.running,
    required this.nodeKey,
    required this.trusted,
    required this.trustJson,
    this.failure,
    this.transportListeners,
    this.nodeStatus,
    this.showAppPreferences = false,
    required this.onShowNodeKey,
    required this.onPairOrConnectTrusted,
    required this.onOpenPolicy,
    required this.onFinishTrustedLocalSetup,
    required this.onOpenCenterAdmin,
    required this.onLanguageChanged,
  });

  final bool busy;
  final bool ready;
  final bool running;
  final String? nodeKey;
  final TrustedNodeIdentity? trusted;
  final String? trustJson;
  final Object? failure;
  final TransportListenerConfiguration? transportListeners;
  final Json? nodeStatus;
  final bool showAppPreferences;
  final VoidCallback? onShowNodeKey;
  final VoidCallback? onPairOrConnectTrusted;
  final VoidCallback? onOpenPolicy;
  final VoidCallback? onFinishTrustedLocalSetup;
  final VoidCallback? onOpenCenterAdmin;
  final ValueChanged<String> onLanguageChanged;

  @override
  Widget build(BuildContext context) {
    final appearance = showAppPreferences
        ? AppAppearance.maybeOf(context)
        : null;
    final isZh = Localizations.localeOf(context).languageCode == 'zh';
    final signing = trusted;
    final hasKey = nodeKey != null && nodeKey!.trim().isNotEmpty;

    return AppPage(
      children: [
        if (showAppPreferences)
          Card(
            child: Padding(
              padding: const EdgeInsets.all(18),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                spacing: 12,
                children: [
                  const CockpitPanelHeader(
                    icon: Icons.tune_rounded,
                    title: 'Interface preferences',
                  ),
                  Wrap(
                    alignment: WrapAlignment.spaceBetween,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    spacing: 10,
                    runSpacing: 8,
                    children: [
                      Text(tr(context, 'Appearance')),
                      const CockpitThemeToggle(),
                    ],
                  ),
                  if (appearance != null)
                    Wrap(
                      alignment: WrapAlignment.spaceBetween,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      spacing: 10,
                      runSpacing: 8,
                      children: [
                        Text(tr(context, 'Language')),
                        CockpitSegmentedBar<bool>(
                          compact: true,
                          selected: isZh,
                          options: const [
                            (value: true, label: '简体中文'),
                            (value: false, label: 'English'),
                          ],
                          onSelected: (wantZh) {
                            final code = wantZh ? 'zh' : 'en';
                            appearance.setLocale(Locale(code));
                            onLanguageChanged(code);
                          },
                        ),
                      ],
                    ),
                ],
              ),
            ),
          ),
        if (signing != null ||
            onPairOrConnectTrusted != null ||
            onOpenCenterAdmin != null)
          Card(
            child: Padding(
              padding: const EdgeInsets.all(18),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                spacing: 12,
                children: [
                  CockpitPanelHeader(
                    icon: Icons.verified_user_outlined,
                    title: 'Network ownership',
                    subtitle: signing == null
                        ? 'Pair this device only if it will sign policy for the network.'
                        : 'Manage device access and network policy from this device.',
                    trailing: CockpitStatusPill(
                      label: tr(
                        context,
                        signing == null
                            ? 'Standard node'
                            : (signing.centerUrl == null
                                  ? 'Trusted signer found'
                                  : 'Network owner'),
                      ),
                      tone: signing?.centerUrl != null
                          ? PillTone.ok
                          : PillTone.neutral,
                      dot: signing?.centerUrl != null,
                      compact: true,
                    ),
                  ),
                  if (signing?.centerUrl case final address?)
                    Text('${tr(context, 'Signing center')}: $address'),
                  if (failure case final error?) FailureText(error),
                  ButtonRow(
                    children: [
                      if (onPairOrConnectTrusted != null ||
                          onOpenPolicy != null)
                        CockpitActionButton(
                          label: tr(
                            context,
                            signing == null
                                ? 'Pair this node'
                                : (signing.centerUrl == null
                                      ? 'Connect signing center'
                                      : 'Manage network'),
                          ),
                          icon: Icons.verified_user_outlined,
                          onPressed: busy
                              ? null
                              : (signing?.centerUrl != null
                                    ? onOpenPolicy
                                    : onPairOrConnectTrusted),
                        ),
                      if (onFinishTrustedLocalSetup != null &&
                          !ready &&
                          !running)
                        OutlinedButton.icon(
                          onPressed: busy ? null : onFinishTrustedLocalSetup,
                          icon: const Icon(Icons.link_rounded, size: 16),
                          label: Text(tr(context, 'Finish local setup')),
                        ),
                      if (trustJson != null && trustJson!.trim().isNotEmpty)
                        OutlinedButton.icon(
                          onPressed: () async {
                            await Clipboard.setData(
                              ClipboardData(text: trustJson!),
                            );
                            if (context.mounted) {
                              showNotice(context, 'Copied trust.json');
                            }
                          },
                          icon: const Icon(Icons.copy_rounded, size: 16),
                          label: Text(tr(context, 'Copy trust.json')),
                        ),
                      if (onOpenCenterAdmin != null)
                        TextButton.icon(
                          onPressed: onOpenCenterAdmin,
                          icon: const Icon(
                            Icons.admin_panel_settings_outlined,
                            size: 16,
                          ),
                          label: Text(tr(context, 'Center administration')),
                        ),
                    ],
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
              spacing: 12,
              children: [
                const CockpitPanelHeader(
                  icon: Icons.fingerprint_rounded,
                  title: 'Node details',
                ),
                if (hasKey)
                  DevicePublicKeyBanner(nodeKey: nodeKey!)
                else if (onShowNodeKey != null)
                  Align(
                    alignment: AlignmentDirectional.centerStart,
                    child: OutlinedButton.icon(
                      onPressed: busy ? null : onShowNodeKey,
                      icon: const Icon(Icons.key_rounded, size: 16),
                      label: Text(tr(context, 'Show device public key')),
                    ),
                  ),
              ],
            ),
          ),
        ),
        if (transportListeners case final listeners?)
          TransportListenersPanel(configuration: listeners, status: nodeStatus),
      ],
    );
  }
}
