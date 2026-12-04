import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import '../services/local_node.dart';
import 'cockpit_charts.dart';
import 'cockpit_widgets.dart';
import 'exit_link_settings.dart';
import 'nat_labels.dart';
import 'overview_analytics_row.dart';
import 'policy_acl_helpers.dart' show splitCsvTokens;
import 'shared.dart';
import 'theme.dart';
import 'topology_preview.dart';

class LocalNodeOverview extends StatefulWidget {
  const LocalNodeOverview({
    super.key,
    required this.status,
    required this.rxSeries,
    required this.txSeries,
    required this.events,
    required this.busy,
    required this.apiUrl,
    required this.onRefresh,
    this.onApplyExitNode,
    this.onStartDaemon,
    this.onOpenLogs,
    this.onPeerTransport,
    this.updateLabel,
  });

  final Json? status;
  final List<double> rxSeries;
  final List<double> txSeries;
  final List<({String badge, String message, String time, PillTone tone})>
  events;
  final bool busy;
  final String apiUrl;
  final VoidCallback onRefresh;
  final Future<void> Function(
    String exitNode,
    bool allowLan,
    List<String>? bypass,
  )?
  onApplyExitNode;
  final VoidCallback? onStartDaemon;
  final VoidCallback? onOpenLogs;
  final Future<void> Function(String peer, String protocol)? onPeerTransport;
  final String? updateLabel;

  @override
  State<LocalNodeOverview> createState() => _LocalNodeOverviewState();
}

class _LocalNodeOverviewState extends State<LocalNodeOverview> {
  final _exitBypass = TextEditingController();
  String _selectedExit = '';
  bool _allowLan = true;

  @override
  void initState() {
    super.initState();
    _loadExitSettings();
  }

  @override
  void didUpdateWidget(covariant LocalNodeOverview oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.status == null) {
      _loadExitSettings();
    } else if (widget.status != null) {
      if (_selectedExit == '${oldWidget.status?['exitNode'] ?? ''}') {
        _selectedExit = '${widget.status?['exitNode'] ?? ''}';
      }
      if (_exitBypass.text == _savedBypass(oldWidget.status)) {
        final saved = _savedBypass(widget.status);
        if (_exitBypass.text != saved) _exitBypass.text = saved;
      }
    }
  }

  void _loadExitSettings() {
    final status = widget.status;
    if (status == null) return;
    _selectedExit = '${status['exitNode'] ?? ''}';
    _allowLan = status['allowLanAccess'] != false;
    _exitBypass.text = _savedBypass(status);
  }

  String _savedBypass(Json? status) =>
      (status?['exitBypass'] as List? ?? const []).join(', ');

  List<String>? _editedBypass() {
    final bypass = splitCsvTokens(_exitBypass.text);
    return bypass.join(', ') == _savedBypass(widget.status) ? null : bypass;
  }

  @override
  void dispose() {
    _exitBypass.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final status = widget.status;
    final daemonOnline = status != null;

    final p = CockpitPalette.of(context);
    final peers = _listOfJson(status?['peers']);
    final onlinePeers = peers.where((x) => x['online'] == true).toList();
    final selfOnline = hasCenterAuthorization(status);
    final directCount = onlinePeers
        .where((x) => '${x['activePath'] ?? ''}'.startsWith('direct'))
        .length;
    final multiHopCount = onlinePeers
        .where((x) => '${x['activePath'] ?? ''}' == 'peer-relay')
        .length;
    final relayCount = onlinePeers
        .where((x) => '${x['activePath'] ?? ''}' == 'relay')
        .length;

    var totalBytes = status?['peerRelayedBytes'] as int?;
    for (final peer in peers) {
      final rx = peer['rxBytes'] as int?;
      final tx = peer['txBytes'] as int?;
      if (totalBytes == null || rx == null || tx == null) {
        totalBytes = null;
        break;
      }
      totalBytes += rx + tx;
    }

    final rtt = (status?['centerRelayRttMs'] as num?)?.toDouble() ?? 0;
    final authorizedStatus = selfOnline ? status : null;
    final nat = authorizedStatus?['nat'] as Map?;
    final relayConnected = authorizedStatus?['relayConnected'] == true;
    final hasRelayRtt = relayConnected && rtt > 0;
    final running = status?['state'] == 'Running';
    final aclRules = status?['aclActiveRules'] as int?;
    final droppedIn = status?['aclDroppedIn'] as int?;
    final droppedOut = status?['aclDroppedOut'] as int?;
    final aclDrop = droppedIn == null || droppedOut == null
        ? null
        : droppedIn + droppedOut;
    final gatewayPkts = status?['gatewayProxiedPkts'] as int?;
    final nodeState = _nodeState(status);
    final latestMbps = running ? widget.rxSeries.lastOrNull : null;

    final exitCandidates = _exitCandidates(peers, _selectedExit);
    final listeners = _activeListeners(status?['activeProtocols']);
    final topology = daemonOnline ? _buildLocalTopology(status) : null;

    final primaryPeer = onlinePeers.isNotEmpty
        ? onlinePeers.first
        : (peers.isNotEmpty ? peers.first : null);

    final kpis = <Widget>[
      CockpitKpiCard(
        icon: Icons.swap_vert_rounded,
        label: tr(context, 'Total traffic'),
        value: totalBytes == null ? '—' : formatBytesCompact(totalBytes),
        tone: running ? PillTone.ok : PillTone.neutral,
        subtitle: latestMbps == null
            ? null
            : '↓ ${latestMbps.toStringAsFixed(2)} Mbps',
        trailingVisual: running && widget.rxSeries.length >= 2
            ? CockpitSparkline(values: widget.rxSeries, color: p.ok)
            : null,
      ),
      CockpitKpiCard(
        icon: Icons.layers_outlined,
        label: tr(context, 'Online mesh nodes'),
        value: selfOnline
            ? '${onlinePeers.length + 1} / ${peers.length + 1}'
            : '—',
        tone: selfOnline ? PillTone.ok : PillTone.neutral,
        badge: daemonOnline
            ? CockpitStatusPill(
                label: tr(context, nodeState),
                tone: running ? PillTone.ok : PillTone.neutral,
                compact: true,
              )
            : CockpitStatusPill(
                label: tr(context, 'Offline'),
                tone: PillTone.warn,
                compact: true,
              ),
        subtitle: daemonOnline
            ? '$directCount ${tr(context, 'Direct')} · $multiHopCount ${tr(context, 'Multi-hop')} · $relayCount ${tr(context, 'Relay')}'
            : null,
      ),
      CockpitKpiCard(
        icon: Icons.bolt_rounded,
        label: tr(context, 'Center relay RTT'),
        value: hasRelayRtt ? '${rtt.toStringAsFixed(1)} ms' : '—',
        tone: relayConnected ? PillTone.info : PillTone.neutral,
        accentColor: p.indigo,
        badge: hasRelayRtt && rtt < 80
            ? CockpitStatusPill(
                label: tr(context, 'Low latency'),
                tone: PillTone.ok,
                compact: true,
              )
            : null,
        subtitle: nat == null
            ? null
            : '${tr(context, 'Local IPv4 NAT')}: ${natTypeLabel(context, nat)}',
        subtitleMaxLines: 3,
      ),
      CockpitKpiCard(
        icon: Icons.compare_arrows_rounded,
        label: tr(context, 'Gateway & ACL'),
        value: gatewayPkts == null ? '—' : _formatThousands(gatewayPkts),
        tone: PillTone.info,
        accentColor: const Color(0xFF6366F1),
        subtitle: daemonOnline
            ? 'ACL ${aclRules ?? '—'} · ${tr(context, 'Drop')} ${aclDrop ?? '—'}'
            : null,
      ),
      CockpitKpiCard(
        icon: Icons.verified_user_outlined,
        label: tr(context, 'Node state'),
        value: tr(context, nodeState),
        tone: running ? PillTone.ok : PillTone.neutral,
        subtitle: daemonOnline
            ? '${status['tunName'] ?? '—'} · Rev #${status['revision'] ?? '—'}'
            : widget.apiUrl,
      ),
    ];

    final showControls = daemonOnline
        ? widget.onApplyExitNode != null
        : widget.onStartDaemon != null;
    final controlCard = !showControls
        ? null
        : _ExitOrStartCard(
            daemonOnline: daemonOnline,
            apiUrl: widget.apiUrl,
            selfName: '${status?['selfName'] ?? ''}',
            ipv4: '${status?['ipv4'] ?? ''}',
            selectedExit: _selectedExit,
            candidates: exitCandidates,
            allowLan: _allowLan,
            exitBypass: _exitBypass,
            listeners: listeners,
            busy: widget.busy,
            onExitChanged: (v) => setState(() => _selectedExit = v),
            onAllowLanChanged: (v) => setState(() => _allowLan = v),
            onApplyExit: () => widget.onApplyExitNode?.call(
              _selectedExit,
              _allowLan,
              _editedBypass(),
            ),
            onStartDaemon: widget.onStartDaemon,
            onRetry: widget.onRefresh,
          );

    return AppPage(
      children: [
        LayoutBuilder(
          builder: (context, constraints) {
            final w = constraints.maxWidth;
            if (w >= 1160) {
              return Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                spacing: 12,
                children: [
                  IntrinsicHeight(
                    child: Row(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      spacing: 12,
                      children: [for (final kpi in kpis) Expanded(child: kpi)],
                    ),
                  ),
                  if (controlCard != null) controlCard.buildWide(context),
                ],
              );
            }
            if (w >= 720) {
              final cells = [
                ...kpis,
                if (controlCard != null) controlCard.buildGridTile(context),
              ];
              return Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                spacing: 12,
                children: [
                  IntrinsicHeight(
                    child: Row(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      spacing: 12,
                      children: [
                        for (var i = 0; i < 3; i++) Expanded(child: cells[i]),
                      ],
                    ),
                  ),
                  IntrinsicHeight(
                    child: Row(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      spacing: 12,
                      children: [
                        for (var i = 3; i < cells.length; i++)
                          Expanded(child: cells[i]),
                      ],
                    ),
                  ),
                ],
              );
            }
            return Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 10,
              children: [
                CockpitResponsiveGrid(
                  minItemWidth: 170,
                  maxColumns: 2,
                  spacing: 10,
                  children: kpis,
                ),
                if (controlCard != null) controlCard.buildWide(context),
              ],
            );
          },
        ),
        if (authorizedStatus != null && _selectedExit.isNotEmpty)
          ExitLinkSettings(
            status: authorizedStatus,
            exit: _selectedExit,
            onPeerTransport: widget.onPeerTransport,
          ),
        if (isDesktopConsole(context))
          TopologyPreview(
            topology,
            desktopCenter: localTopologyCenter(status),
            desktopMetadata: [
              if (widget.updateLabel case final label?)
                CockpitStatusPill(
                  label: tr(context, label),
                  tone: PillTone.ok,
                  dot: true,
                  compact: true,
                ),
              if (status?['revision'] case final int revision)
                CockpitStatusPill(
                  label: 'Rev #$revision',
                  tone: PillTone.neutral,
                  compact: true,
                ),
              if (status?['magicDNSSuffix'] case final String suffix
                  when suffix.isNotEmpty)
                CockpitStatusPill(
                  label: suffix,
                  tone: PillTone.info,
                  compact: true,
                ),
            ],
          )
        else
          Card(
            child: Padding(
              padding: const EdgeInsets.all(18),
              child: TopologyPreview(topology),
            ),
          ),
        OverviewAnalyticsRow(
          rxSeries: widget.rxSeries,
          txSeries: widget.txSeries,
          selectedPeer: primaryPeer,
          events: widget.events,
          onOpenLogs: widget.onOpenLogs,
        ),
      ],
    );
  }
}

class _ExitOrStartCard {
  const _ExitOrStartCard({
    required this.daemonOnline,
    required this.apiUrl,
    required this.selfName,
    required this.ipv4,
    required this.selectedExit,
    required this.candidates,
    required this.allowLan,
    required this.exitBypass,
    required this.listeners,
    required this.busy,
    required this.onExitChanged,
    required this.onAllowLanChanged,
    required this.onApplyExit,
    required this.onStartDaemon,
    required this.onRetry,
  });

  final bool daemonOnline;
  final String apiUrl;
  final String selfName;
  final String ipv4;
  final String selectedExit;
  final List<({String value, String label})> candidates;
  final bool allowLan;
  final TextEditingController exitBypass;
  final List<({String proto, String addr})> listeners;
  final bool busy;
  final ValueChanged<String> onExitChanged;
  final ValueChanged<bool> onAllowLanChanged;
  final VoidCallback onApplyExit;
  final VoidCallback? onStartDaemon;
  final VoidCallback onRetry;

  Widget _bypassField(BuildContext context) => TextField(
    controller: exitBypass,
    enabled: !busy,
    decoration: InputDecoration(
      isDense: true,
      labelText: tr(context, 'Direct destinations (IP/CIDR)'),
      hintText: '192.168.100.0/24, 192.168.8.0/24',
      helperText: tr(context, 'Other networks, separated by commas.'),
    ),
  );

  Widget buildGridTile(BuildContext context) {
    final p = CockpitPalette.of(context);
    if (!daemonOnline) {
      return Card(
        child: Padding(
          padding: const EdgeInsets.fromLTRB(15, 13, 15, 13),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            spacing: 8,
            children: [
              Row(
                spacing: 7,
                children: [
                  Container(
                    width: 26,
                    height: 26,
                    decoration: BoxDecoration(
                      color: p.warn.withValues(alpha: .14),
                      borderRadius: BorderRadius.circular(8),
                    ),
                    child: Icon(
                      Icons.power_settings_new_rounded,
                      size: 15,
                      color: p.warn,
                    ),
                  ),
                  Expanded(
                    child: Text(
                      tr(context, 'Local daemon'),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: Theme.of(context).textTheme.bodySmall?.copyWith(
                        color: p.muted,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  ),
                ],
              ),
              Text(
                tr(context, 'Local node daemon not running'),
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: Theme.of(context).textTheme.titleSmall,
              ),
              Wrap(
                spacing: 6,
                runSpacing: 6,
                children: [
                  CockpitActionButton(
                    label: tr(context, 'Start local daemon'),
                    icon: Icons.play_arrow_rounded,
                    compact: true,
                    onPressed: busy ? null : onStartDaemon,
                  ),
                  OutlinedButton(
                    onPressed: busy ? null : onRetry,
                    style: compactCockpitButtonStyle(context),
                    child: Text(tr(context, 'Refresh')),
                  ),
                ],
              ),
            ],
          ),
        ),
      );
    }

    return Card(
      child: Padding(
        padding: const EdgeInsets.fromLTRB(15, 13, 15, 13),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          mainAxisAlignment: MainAxisAlignment.spaceBetween,
          spacing: 8,
          children: [
            Row(
              spacing: 7,
              children: [
                Container(
                  width: 26,
                  height: 26,
                  decoration: BoxDecoration(
                    color: p.teal.withValues(alpha: .12),
                    borderRadius: BorderRadius.circular(8),
                  ),
                  child: Icon(Icons.public_rounded, size: 15, color: p.teal),
                ),
                Expanded(
                  child: Text(
                    tr(context, 'Global exit node'),
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: Theme.of(context).textTheme.bodySmall
                        ?.copyWith(color: p.muted, fontWeight: FontWeight.w600),
                  ),
                ),
                if (ipv4.isNotEmpty)
                  CockpitStatusPill(
                    label: ipv4,
                    tone: PillTone.ok,
                    compact: true,
                  )
                else if (selfName.isNotEmpty)
                  CockpitStatusPill(
                    label: selfName,
                    tone: PillTone.neutral,
                    compact: true,
                  ),
              ],
            ),
            DropdownButtonFormField<String>(
              initialValue: candidates.any((c) => c.value == selectedExit)
                  ? selectedExit
                  : '',
              isExpanded: true,
              decoration: const InputDecoration(isDense: true),
              items: [
                for (final item in candidates)
                  DropdownMenuItem(
                    value: item.value,
                    child: Text(item.label, overflow: TextOverflow.ellipsis),
                  ),
              ],
              onChanged: busy
                  ? null
                  : (v) {
                      if (v != null) onExitChanged(v);
                    },
            ),
            _bypassField(context),
            Wrap(
              alignment: WrapAlignment.spaceBetween,
              crossAxisAlignment: WrapCrossAlignment.center,
              spacing: 6,
              runSpacing: 4,
              children: [
                Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Checkbox(
                      value: allowLan,
                      visualDensity: VisualDensity.compact,
                      onChanged: busy
                          ? null
                          : (v) => onAllowLanChanged(v == true),
                    ),
                    Text(
                      tr(context, 'Allow local LAN'),
                      style: Theme.of(context).textTheme.bodySmall,
                    ),
                  ],
                ),
                CockpitActionButton(
                  label: tr(context, 'Apply'),
                  compact: true,
                  onPressed: busy ? null : onApplyExit,
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }

  Widget buildWide(BuildContext context) {
    final p = CockpitPalette.of(context);
    if (!daemonOnline) {
      return Card(
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
          child: Wrap(
            alignment: WrapAlignment.spaceBetween,
            crossAxisAlignment: WrapCrossAlignment.center,
            spacing: 12,
            runSpacing: 8,
            children: [
              Wrap(
                spacing: 10,
                runSpacing: 6,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  CockpitStatusPill(
                    label: tr(context, 'Offline'),
                    tone: PillTone.warn,
                    dot: true,
                    compact: true,
                  ),
                  Text(
                    tr(context, 'Local node daemon not running'),
                    style: Theme.of(context).textTheme.titleSmall,
                  ),
                  Text(
                    apiUrl,
                    style: Theme.of(context).textTheme.bodySmall
                        ?.copyWith(fontFamily: 'monospace', color: p.muted),
                  ),
                ],
              ),
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children: [
                  CockpitActionButton(
                    label: tr(context, 'Start local daemon'),
                    icon: Icons.play_arrow_rounded,
                    compact: true,
                    onPressed: busy ? null : onStartDaemon,
                  ),
                  OutlinedButton.icon(
                    onPressed: busy ? null : onRetry,
                    style: compactCockpitButtonStyle(context),
                    icon: const Icon(Icons.refresh_rounded, size: 15),
                    label: Text(tr(context, 'Retry connection')),
                  ),
                ],
              ),
            ],
          ),
        ),
      );
    }

    return Card(
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 11),
        child: Wrap(
          alignment: WrapAlignment.spaceBetween,
          crossAxisAlignment: WrapCrossAlignment.center,
          spacing: 12,
          runSpacing: 8,
          children: [
            Wrap(
              spacing: 10,
              runSpacing: 8,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                // Keep the exit controls and listeners in place as addresses change.
                SizedBox(
                  width: 260,
                  child: Row(
                    spacing: 10,
                    children: [
                      if (selfName.isNotEmpty)
                        Flexible(
                          child: Tooltip(
                            message: selfName,
                            child: CockpitStatusPill(
                              label: selfName,
                              icon: Icons.laptop_windows_rounded,
                              tone: PillTone.neutral,
                              compact: true,
                            ),
                          ),
                        ),
                      if (ipv4.isNotEmpty)
                        Flexible(
                          child: Tooltip(
                            message: ipv4,
                            child: InkWell(
                              borderRadius: BorderRadius.circular(999),
                              onTap: () async {
                                await Clipboard.setData(
                                  ClipboardData(text: ipv4),
                                );
                                if (context.mounted) {
                                  showNotice(context, 'Copied');
                                }
                              },
                              child: CockpitStatusPill(
                                label: ipv4,
                                icon: Icons.copy_rounded,
                                tone: PillTone.ok,
                                compact: true,
                              ),
                            ),
                          ),
                        ),
                    ],
                  ),
                ),
                Text(
                  tr(context, 'Global exit node'),
                  style: Theme.of(context).textTheme.titleSmall,
                ),
                SizedBox(
                  width: 250,
                  child: DropdownButtonFormField<String>(
                    initialValue: candidates.any((c) => c.value == selectedExit)
                        ? selectedExit
                        : '',
                    isExpanded: true,
                    decoration: const InputDecoration(isDense: true),
                    items: [
                      for (final item in candidates)
                        DropdownMenuItem(
                          value: item.value,
                          child: Text(
                            item.label,
                            overflow: TextOverflow.ellipsis,
                          ),
                        ),
                    ],
                    onChanged: busy
                        ? null
                        : (v) {
                            if (v != null) onExitChanged(v);
                          },
                  ),
                ),
                Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Checkbox(
                      value: allowLan,
                      visualDensity: VisualDensity.compact,
                      onChanged: busy
                          ? null
                          : (v) => onAllowLanChanged(v == true),
                    ),
                    Text(
                      tr(context, 'Allow local LAN'),
                      style: Theme.of(context).textTheme.bodySmall,
                    ),
                  ],
                ),
                CockpitActionButton(
                  label: tr(context, 'Apply'),
                  compact: true,
                  onPressed: busy ? null : onApplyExit,
                ),
              ],
            ),
            _bypassField(context),
            if (listeners.isNotEmpty)
              Wrap(
                spacing: 8,
                runSpacing: 6,
                children: [
                  for (final l in listeners)
                    CockpitStatusPill(
                      label: '${l.proto.toUpperCase()} ${l.addr}',
                      tone: PillTone.ok,
                      dot: true,
                      compact: true,
                    ),
                ],
              )
            else
              Text(
                tr(context, 'No active listeners'),
                style: Theme.of(context).textTheme.bodySmall
                    ?.copyWith(color: p.muted),
              ),
          ],
        ),
      ),
    );
  }
}

List<Json> _listOfJson(Object? raw) =>
    (raw as List? ?? const []).whereType<Json>().toList(growable: false);

List<({String value, String label})> _exitCandidates(
  List<Json> peers,
  String current,
) {
  final out = <({String value, String label})>[
    (value: '', label: 'Direct / Off'),
  ];
  for (final peer in peers) {
    final routes = (peer['approvedRoutes'] as List? ?? const [])
        .map((e) => '$e')
        .toList();
    final isExit = routes.contains('0.0.0.0/0') || routes.contains('::/0');
    final name = '${peer['name'] ?? peer['hostname'] ?? peer['ipv4'] ?? ''}';
    if (!isExit && name != current && peer['ipv4'] != current) continue;
    final ip = '${peer['ipv4'] ?? ''}';
    final rtt = (peer['rttMillis'] as num?)?.toDouble();
    final suffix = rtt != null && rtt > 0
        ? ' · ${rtt.toStringAsFixed(0)} ms'
        : '';
    out.add((
      value: name.isNotEmpty ? name : ip,
      label: '${name.isNotEmpty ? name : ip} ($ip)$suffix',
    ));
  }
  return out;
}

List<({String proto, String addr})> _activeListeners(Object? raw) {
  if (raw is! Map) return const [];
  final out = <({String proto, String addr})>[];
  for (final entry in raw.entries) {
    final addr = '${entry.value}'.trim();
    if (addr.isEmpty) continue;
    final idx = addr.lastIndexOf(':');
    out.add((
      proto: '${entry.key}',
      addr: idx >= 0 ? addr.substring(idx) : addr,
    ));
  }
  return out;
}

String _nodeState(Json? status) => switch (status?['state']) {
  'Running' => 'Running',
  'WaitingForControl' => 'Waiting for control',
  'Stopped' => 'Stopped',
  _ => 'Unknown',
};

String _localTopologyNodeKey(Json status) =>
    '${status['selfNodeKey'] ?? 'self'}';

Json? localNodeTopology(Json? status) =>
    hasCenterAuthorization(status) ? _buildLocalTopology(status!) : null;

TopologyCenter? localTopologyCenter(Json? status) {
  if (status == null || !hasCenterAuthorization(status)) return null;
  final address = status['serverUrl'];
  if (address is! String) return null;
  final url = Uri.tryParse(address.trim());
  if (url == null ||
      url.host.isEmpty ||
      !['http', 'https'].contains(url.scheme)) {
    return null;
  }
  final relay = status['relayConnected'];
  final rtt = status['centerRelayRttMs'];
  return (
    origin: Uri.parse(url.origin),
    localNodeKey: _localTopologyNodeKey(status),
    relayConnected: relay is bool ? relay : null,
    signalingOnly: status['centerRelaySignalingOnly'] == true,
    relayRttMs: rtt is num && rtt.isFinite && rtt > 0 ? rtt.toDouble() : null,
  );
}

Json _buildLocalTopology(Json status) {
  final selfKey = _localTopologyNodeKey(status);
  final selfName = '${status['selfName'] ?? 'this-node'}';
  final nodes = <Json>[
    {
      'key': selfKey,
      'name': selfName,
      'online': status['state'] == 'Running',
      'ip': '${status['ipv4'] ?? ''}',
      'canRelay': status['canRelay'] == true,
    },
  ];
  final links = <Json>[];
  for (final peer in _listOfJson(status['peers'])) {
    final key = '${peer['nodeKey'] ?? peer['name'] ?? peer['ipv4']}';
    nodes.add({
      'key': key,
      'name': '${peer['name'] ?? peer['hostname'] ?? key}',
      'online': peer['online'] == true,
      'ip': '${peer['ipv4'] ?? ''}',
      'canRelay': peer['canRelay'] == true,
      'activePath': peer['activePath'],
    });
    final path = '${peer['activePath'] ?? ''}';
    if (peer['online'] == true &&
        (path.startsWith('direct-') ||
            path == 'peer-relay' ||
            path == 'relay')) {
      final proto = path.startsWith('direct-') ? path.substring(7) : path;
      links.add({
        'a': selfKey,
        'b': key,
        'proto': proto,
        'rttMs': peer['rttMillis'],
        'loss': peer['lossRate'] ?? (path.startsWith('direct-') ? 0 : null),
        'pathDelivery': peer['pathDelivery'],
        'reversePathDelivery': peer['reversePathDelivery'],
        'pathLoad': peer['pathLoad'],
        'reversePathLoad': peer['reversePathLoad'],
      });
    }
  }
  return {'nodes': nodes, 'links': links};
}

String formatBytesCompact(int bytes) {
  if (bytes <= 0) return '0 B';
  var amount = bytes.toDouble();
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  var unit = 0;
  while (amount >= 1024 && unit < units.length - 1) {
    amount /= 1024;
    unit++;
  }
  return '${amount.toStringAsFixed(unit == 0 ? 0 : 2)} ${units[unit]}';
}

String _formatThousands(int value) {
  final raw = '$value';
  final buf = StringBuffer();
  for (var i = 0; i < raw.length; i++) {
    if (i > 0 && (raw.length - i) % 3 == 0) buf.write(',');
    buf.write(raw[i]);
  }
  return buf.toString();
}
