import 'dart:math' as math;

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import '../services/local_node.dart';
import '../services/node_backend.dart';
import 'cockpit_charts.dart';
import 'cockpit_widgets.dart';
import 'nat_labels.dart';
import 'shared.dart';
import 'theme.dart';

class LocalNodeDiagnosticsTab extends StatefulWidget {
  const LocalNodeDiagnosticsTab({
    super.key,
    required this.status,
    required this.client,
    required this.onRefresh,
    this.capabilities = desktopNodeCapabilities,
    this.initialTarget = '',
  });

  final Json? status;
  final LocalNodeBackend client;
  final Set<NodeCapability> capabilities;
  final VoidCallback onRefresh;
  final String initialTarget;

  @override
  State<LocalNodeDiagnosticsTab> createState() =>
      _LocalNodeDiagnosticsTabState();
}

class _LocalNodeDiagnosticsTabState extends State<LocalNodeDiagnosticsTab> {
  final _pingTarget = TextEditingController();
  final _dnsQuery = TextEditingController();
  Json? _netcheck;
  Json? _dnsResult;
  final List<({String name, double rtt, String via, String time})>
  _pingHistory = [];
  Object? _error;
  bool _busy = false;

  @override
  void initState() {
    super.initState();
    final online = _onlinePeers();
    if (widget.initialTarget.isNotEmpty) {
      _pingTarget.text = widget.initialTarget;
    } else if (online.isNotEmpty) {
      _pingTarget.text =
          '${online.first['name'] ?? online.first['ipv4'] ?? ''}';
    }
  }

  @override
  void dispose() {
    _pingTarget.dispose();
    _dnsQuery.dispose();
    super.dispose();
  }

  @override
  void didUpdateWidget(LocalNodeDiagnosticsTab oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.initialTarget != widget.initialTarget &&
        widget.initialTarget.isNotEmpty) {
      _pingTarget.text = widget.initialTarget;
    }
    if (oldWidget.client != widget.client ||
        !hasCenterAuthorization(widget.status)) {
      _netcheck = null;
      _dnsResult = null;
      _pingHistory.clear();
    }
  }

  List<Json> _onlinePeers() => !hasCenterAuthorization(widget.status)
      ? const []
      : (widget.status?['peers'] as List? ?? const [])
            .whereType<Json>()
            .where((p) => p['online'] == true)
            .toList(growable: false);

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

  String _nowShort() {
    final d = DateTime.now();
    final m = d.minute.toString().padLeft(2, '0');
    final s = d.second.toString().padLeft(2, '0');
    return '$m:$s';
  }

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final authorized = hasCenterAuthorization(widget.status);
    final peers =
        (authorized ? (widget.status?['peers'] as List? ?? const []) : const [])
            .whereType<Json>()
            .toList();
    final online = _onlinePeers();
    final authorizedStatus = authorized ? widget.status : null;
    final natMap = authorizedStatus?['nat'] as Map?;
    final natLabel = natTypeLabel(context, natMap);
    final publicEp = '${natMap?['publicUdpAddr'] ?? '—'}';
    final upnp = switch (natMap) {
      null => '—',
      _
          when natMap['upnpMappedUdp'] != null ||
              natMap['upnpMappedTcp'] != null =>
        tr(context, 'Active'),
      _ => tr(context, 'Not mapped'),
    };
    final relayRtt = authorized
        ? (_netcheck?['centerRelayRttMs'] as num? ??
                  widget.status?['centerRelayRttMs'] as num? ??
                  0)
              .toDouble()
        : 0.0;
    final relayState =
        widget.status?['relayConnected'] ?? _netcheck?['relayConnected'];
    final relayConnected = authorized && relayState is bool ? relayState : null;
    final candidates = (_netcheck?['candidates'] as List? ?? const [])
        .whereType<Json>()
        .toList();

    final activeProtos =
        (_netcheck?['localTransports'] ?? widget.status?['activeProtocols'])
            as Map? ??
        const {};
    final hasTransportData =
        widget.status != null ||
        _netcheck?.containsKey('localTransports') == true;
    const transports = {
      'udp': 'UDP Direct',
      'hy2': 'Hysteria 2',
      'anytls': 'AnyTLS',
      'tcp': 'TCP Direct',
    };
    final listening = transports.keys.where(activeProtos.containsKey).length;
    final relayTone = switch (relayConnected) {
      true => PillTone.ok,
      false => PillTone.danger,
      null => PillTone.neutral,
    };

    return AppPage.workbench(
      children: [
        if (_busy) const LinearProgressIndicator(),
        if (_error case final error?) FailureText(error),

        CockpitResponsiveGrid(
          minItemWidth: 200,
          maxColumns: 4,
          children: [
            CockpitKpiCard(
              icon: Icons.monitor_heart_outlined,
              label: tr(context, 'Center relay'),
              value: tr(context, switch (relayConnected) {
                true => 'Connected',
                false => 'Offline',
                null => 'Unknown',
              }),
              tone: relayTone,
              subtitle: authorized
                  ? '${online.length} / ${peers.length} ${tr(context, 'Online')}'
                  : null,
            ),
            CockpitKpiCard(
              icon: Icons.shield_outlined,
              label: tr(context, 'Local IPv4 NAT'),
              value: natLabel,
              tone: PillTone.info,
              subtitle: 'UPnP: $upnp',
            ),
            CockpitKpiCard(
              icon: Icons.schedule_rounded,
              label: tr(context, 'Center relay RTT'),
              value: relayRtt > 0 ? '${relayRtt.toStringAsFixed(1)} ms' : '—',
              tone: relayRtt > 0 ? PillTone.info : PillTone.neutral,
              subtitle: publicEp,
            ),
            CockpitKpiCard(
              icon: Icons.verified_user_outlined,
              label: tr(context, 'Listening transports'),
              value: hasTransportData
                  ? '$listening / ${transports.length}'
                  : '—',
              tone: listening > 0 ? PillTone.ok : PillTone.neutral,
              subtitle: 'UDP / HY2 / AnyTLS / TCP',
              trailingVisual: hasTransportData
                  ? CockpitRingGauge(
                      progress: listening / transports.length,
                      label:
                          '${(listening * 100 / transports.length).round()}%',
                      color: listening > 0 ? p.ok : p.muted,
                      size: 44,
                    )
                  : null,
            ),
          ],
        ),

        // 2x2 independent-column diagnostic workbench so short upper cards do
        // not leave blank vertical gaps above taller lower cards.
        _DiagnosticsMasonryGrid(
          children: [
            // Card 1: NAT & Multi-Protocol Probe
            Card(
              child: Padding(
                padding: const EdgeInsets.all(18),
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
                        crossAxisAlignment: WrapCrossAlignment.center,
                        children: [
                          if (widget.capabilities.contains(NodeCapability.roam))
                            OutlinedButton.icon(
                              onPressed: _busy
                                  ? null
                                  : () => _run(() async {
                                      await widget.client.notifyNetworkChange();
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
                          if (widget.capabilities.contains(
                            NodeCapability.netCheck,
                          ))
                            CockpitActionButton(
                              label: tr(context, 'Run NetCheck'),
                              icon: Icons.play_arrow_rounded,
                              compact: true,
                              onPressed: _busy || !authorized
                                  ? null
                                  : () => _run(() async {
                                      final client = widget.client;
                                      final res = await client.netCheck();
                                      if (!mounted ||
                                          widget.client != client ||
                                          !hasCenterAuthorization(
                                            widget.status,
                                          )) {
                                        return;
                                      }
                                      setState(() => _netcheck = res);
                                      widget.onRefresh();
                                    }),
                            ),
                        ],
                      ),
                    ),
                    Wrap(
                      spacing: 8,
                      runSpacing: 8,
                      children: [
                        for (final entry in transports.entries)
                          CockpitStatusPill(
                            label: entry.value,
                            icon: activeProtos.containsKey(entry.key)
                                ? Icons.check_circle_outline_rounded
                                : Icons.radio_button_unchecked_rounded,
                            tone: activeProtos.containsKey(entry.key)
                                ? PillTone.ok
                                : PillTone.neutral,
                            compact: true,
                          ),
                      ],
                    ),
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
                      value: publicEp,
                      compact: true,
                      selectable: true,
                    ),
                    KeyValueRow(
                      label: 'Center relay RTT',
                      value: relayRtt > 0
                          ? '${relayRtt.toStringAsFixed(1)} ms'
                          : '—',
                      compact: true,
                    ),
                    KeyValueRow(
                      label: 'Discovered candidates',
                      value: '${_netcheck?['candidateCount'] ?? '—'}',
                      compact: true,
                    ),
                  ],
                ),
              ),
            ),

            // Card 2: Interactive Peer Ping with Visual RTT Bar History
            if (widget.capabilities.contains(NodeCapability.ping))
              Card(
                child: Padding(
                  padding: const EdgeInsets.all(18),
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
                                labelText: tr(
                                  context,
                                  'Target node name or IP',
                                ),
                                hintText: '10.77.0.2',
                              ),
                            ),
                          ),
                          CockpitActionButton(
                            label: 'Ping',
                            icon: Icons.send_rounded,
                            onPressed: _busy || !authorized
                                ? null
                                : () => _run(() async {
                                    final target = _pingTarget.text.trim();
                                    if (target.isEmpty) return;
                                    final client = widget.client;
                                    final res = await client.ping(target);
                                    if (!mounted ||
                                        widget.client != client ||
                                        !hasCenterAuthorization(
                                          widget.status,
                                        )) {
                                      return;
                                    }
                                    final rtt = res['rttMillis'];
                                    if (rtt is! num ||
                                        !rtt.isFinite ||
                                        rtt < 0) {
                                      throw const AppFailure(
                                        'invalid_response',
                                      );
                                    }
                                    setState(() {
                                      if (_pingHistory.length >= 8) {
                                        _pingHistory.removeAt(0);
                                      }
                                      _pingHistory.add((
                                        name: '${res['targetName'] ?? target}',
                                        rtt: rtt.toDouble(),
                                        via: '${res['via'] ?? '—'}',
                                        time: _nowShort(),
                                      ));
                                    });
                                  }),
                          ),
                        ],
                      ),
                      if (online.isNotEmpty)
                        Wrap(
                          spacing: 6,
                          runSpacing: 6,
                          children: [
                            for (final peer in online.take(5))
                              ActionChip(
                                label: Text('${peer['name'] ?? peer['ipv4']}'),
                                onPressed: () => setState(
                                  () => _pingTarget.text =
                                      '${peer['name'] ?? peer['ipv4']}',
                                ),
                              ),
                          ],
                        ),
                      if (_pingHistory.isEmpty)
                        Text(
                          tr(
                            context,
                            'Select a peer above and click Ping to record live RTT samples.',
                          ),
                          style: Theme.of(context).textTheme.bodySmall
                              ?.copyWith(color: p.muted),
                        )
                      else
                        _PingHistoryChart(history: _pingHistory),
                    ],
                  ),
                ),
              ),

            // Card 3: MagicDNS Lookup
            if (widget.capabilities.contains(NodeCapability.dns))
              Card(
                child: Padding(
                  padding: const EdgeInsets.all(18),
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
                            onPressed: _busy || !authorized
                                ? null
                                : () => _run(() async {
                                    final q = _dnsQuery.text.trim();
                                    if (q.isEmpty) return;
                                    final client = widget.client;
                                    final res = await client.lookupDns(q);
                                    if (!mounted ||
                                        widget.client != client ||
                                        !hasCenterAuthorization(
                                          widget.status,
                                        )) {
                                      return;
                                    }
                                    setState(() => _dnsResult = res);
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

            // Card 4: Discovered Endpoint Candidates
            Card(
              child: Padding(
                padding: const EdgeInsets.all(18),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  spacing: 10,
                  children: [
                    const CockpitPanelHeader(
                      icon: Icons.settings_ethernet_rounded,
                      title: 'Discovered candidates',
                    ),
                    if (candidates.isEmpty)
                      Text(
                        tr(
                          context,
                          _netcheck == null
                              ? 'Run NetCheck to inspect local and STUN-discovered transport endpoints.'
                              : 'No endpoint candidates were reported.',
                        ),
                        style: Theme.of(context).textTheme.bodySmall
                            ?.copyWith(color: p.muted),
                      )
                    else
                      for (final c in candidates) ...[
                        const Divider(height: 1),
                        Padding(
                          padding: const EdgeInsets.symmetric(vertical: 6),
                          child: Row(
                            mainAxisAlignment: MainAxisAlignment.spaceBetween,
                            children: [
                              Wrap(
                                spacing: 8,
                                crossAxisAlignment: WrapCrossAlignment.center,
                                children: [
                                  CockpitStatusPill(
                                    label: '${c['proto'] ?? '—'}'.toUpperCase(),
                                    tone: PillTone.info,
                                    compact: true,
                                  ),
                                  Text(
                                    c['isLan'] == true
                                        ? tr(context, 'LAN')
                                        : '',
                                    style: Theme.of(context)
                                        .textTheme
                                        .bodySmall,
                                  ),
                                ],
                              ),
                              InkWell(
                                onTap: () async {
                                  final addr =
                                      '${c['address'] ?? c['addr'] ?? ''}';
                                  if (addr.isEmpty) return;
                                  await Clipboard.setData(
                                    ClipboardData(text: addr),
                                  );
                                  if (context.mounted) {
                                    showNotice(context, 'Copied');
                                  }
                                },
                                child: Text(
                                  '${c['address'] ?? c['addr'] ?? ''}',
                                  style: const TextStyle(
                                    fontFamily: 'monospace',
                                    fontSize: 12.5,
                                    fontWeight: FontWeight.w600,
                                  ),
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
        ),
      ],
    );
  }
}

class _DiagnosticsMasonryGrid extends StatelessWidget {
  const _DiagnosticsMasonryGrid({required this.children});

  final List<Widget> children;

  @override
  Widget build(BuildContext context) {
    const spacing = 12.0;
    return LayoutBuilder(
      builder: (context, constraints) {
        final maxWidth = constraints.maxWidth.isFinite
            ? constraints.maxWidth
            : MediaQuery.sizeOf(context).width;
        if (maxWidth < 732 || children.length < 2) {
          return Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            spacing: spacing,
            children: children,
          );
        }
        final left = <Widget>[];
        final right = <Widget>[];
        for (var i = 0; i < children.length; i++) {
          (i.isEven ? left : right).add(children[i]);
        }
        return Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          spacing: spacing,
          children: [
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                spacing: spacing,
                children: left,
              ),
            ),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                spacing: spacing,
                children: right,
              ),
            ),
          ],
        );
      },
    );
  }
}

class _PingHistoryChart extends StatelessWidget {
  const _PingHistoryChart({required this.history});

  final List<({String name, double rtt, String via, String time})> history;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    var maxRtt = 60.0;
    for (final item in history) {
      if (item.rtt > maxRtt) maxRtt = item.rtt;
    }
    final latest = history.last;
    return Container(
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: p.cardSubtle,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: p.border),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        spacing: 10,
        children: [
          SizedBox(
            height: 78,
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.end,
              spacing: 8,
              children: [
                for (final item in history)
                  Expanded(
                    child: Column(
                      mainAxisAlignment: MainAxisAlignment.end,
                      spacing: 3,
                      children: [
                        Text(
                          item.rtt.toStringAsFixed(0),
                          style: TextStyle(
                            fontSize: 10,
                            fontWeight: FontWeight.w700,
                            color: p.ink,
                          ),
                        ),
                        Container(
                          height: math.max(8, (item.rtt / maxRtt) * 42),
                          decoration: BoxDecoration(
                            borderRadius: BorderRadius.circular(4),
                            gradient: LinearGradient(
                              begin: Alignment.topCenter,
                              end: Alignment.bottomCenter,
                              colors: [p.ok, p.teal.withValues(alpha: .5)],
                            ),
                          ),
                        ),
                        Text(
                          item.time,
                          style: TextStyle(fontSize: 9.5, color: p.muted),
                        ),
                      ],
                    ),
                  ),
              ],
            ),
          ),
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              Text(latest.name, style: Theme.of(context).textTheme.labelLarge),
              Text(
                '${latest.rtt.toStringAsFixed(1)} ms via ${latest.via}',
                style: TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w700,
                  color: p.ok,
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }
}
