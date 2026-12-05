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
import 'transport_listeners_panel.dart';
import 'topology_preview.dart';

export 'shared.dart' show formatBytesCompact;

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
    this.onPing,
    this.onOpenDiagnostics,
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
  final Future<Json> Function(String target)? onPing;
  final ValueChanged<String>? onOpenDiagnostics;
  final String? updateLabel;

  @override
  State<LocalNodeOverview> createState() => _LocalNodeOverviewState();
}

class _LocalNodeOverviewState extends State<LocalNodeOverview> {
  final _exitBypass = TextEditingController();
  String _selectedExit = '';
  bool _allowLan = true;
  String? _pingingKey;
  final _pingResults = <String, String>{};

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
      if (_allowLan == (oldWidget.status?['allowLanAccess'] != false)) {
        _allowLan = widget.status?['allowLanAccess'] != false;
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
    final topology = daemonOnline ? _buildLocalTopology(status) : null;
    final onlineRate = selfOnline && peers.isNotEmpty
        ? onlinePeers.length / peers.length
        : null;

    final kpis = <Widget>[
      CockpitKpiCard(
        dense: true,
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
        dense: true,
        icon: Icons.layers_outlined,
        label: tr(context, 'Online mesh nodes'),
        value: selfOnline ? '${onlinePeers.length} / ${peers.length}' : '—',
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
        dense: true,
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
        dense: true,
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
        dense: true,
        icon: Icons.verified_user_outlined,
        label: tr(context, 'Node online rate'),
        value: onlineRate == null ? '—' : '${(onlineRate * 100).round()}%',
        tone: selfOnline ? PillTone.ok : PillTone.neutral,
        trailingVisual: onlineRate == null
            ? null
            : CockpitRingGauge(
                progress: onlineRate,
                label: '',
                color: p.ok,
                size: 40,
              ),
      ),
    ];

    final controlCard = _ExitOrStartCard(
      daemonOnline: daemonOnline,
      apiUrl: widget.apiUrl,
      selectedExit: _selectedExit,
      candidates: exitCandidates,
      allowLan: _allowLan,
      exitBypass: _exitBypass,
      transportStatus: status,
      busy: widget.busy,
      onExitChanged: (v) => setState(() => _selectedExit = v),
      onAllowLanChanged: (v) => setState(() => _allowLan = v),
      onApplyExit: widget.onApplyExitNode == null
          ? null
          : () => widget.onApplyExitNode!(
              _selectedExit,
              _allowLan,
              _editedBypass(),
            ),
      onStartDaemon: widget.onStartDaemon,
      onRetry: widget.onRefresh,
    );
    final showControls = daemonOnline || widget.onStartDaemon != null;

    return AppPage.workbench(
      children: [
        LayoutBuilder(
          builder: (context, constraints) {
            final w = constraints.maxWidth;
            if (w >= 1120) {
              return Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                spacing: 10,
                children: [
                  IntrinsicHeight(
                    child: Row(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      spacing: 10,
                      children: [for (final kpi in kpis) Expanded(child: kpi)],
                    ),
                  ),
                  if (showControls) controlCard.buildWide(context),
                ],
              );
            }
            if (w >= 680) {
              final cells = [
                ...kpis,
                if (showControls) controlCard.buildGridTile(context),
              ];
              return Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                spacing: 10,
                children: [
                  IntrinsicHeight(
                    child: Row(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      spacing: 10,
                      children: [
                        for (var i = 0; i < 3; i++) Expanded(child: cells[i]),
                      ],
                    ),
                  ),
                  IntrinsicHeight(
                    child: Row(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      spacing: 10,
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
                if (showControls) controlCard.buildGridTile(context),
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
        if (isDesktopConsole(context) && topology != null)
          TopologyPreview(
            topology,
            desktopCenter: localTopologyCenter(status),
            localNodeKey: _localTopologyNodeKey(status!),
            nodeActions:
                widget.onPing == null && widget.onOpenDiagnostics == null
                ? null
                : _peerActions,
            desktopBelow: (node) => _analytics(node?['localPeer'] as Json?),
            desktopMetadata: [
              if (widget.updateLabel case final label?)
                CockpitStatusPill(
                  label: tr(context, label),
                  tone: PillTone.ok,
                  dot: true,
                  compact: true,
                ),
            ],
          )
        else
          Card(
            child: Padding(
              padding: const EdgeInsets.all(18),
              child: TopologyPreview(
                topology,
                desktopCenter: localTopologyCenter(status),
              ),
            ),
          ),
        if (!isDesktopConsole(context) || topology == null)
          _analytics(onlinePeers.firstOrNull ?? peers.firstOrNull),
        if (authorizedStatus != null)
          _identityFooter(context, authorizedStatus),
      ],
    );
  }

  Widget _analytics(Json? peer) => OverviewAnalyticsRow(
    rxSeries: widget.rxSeries,
    txSeries: widget.txSeries,
    selectedPeer: peer,
    events: widget.events,
    onOpenLogs: widget.onOpenLogs,
  );

  Widget _peerActions(Json node) {
    final peer = node['localPeer'] as Json?;
    final name = '${peer?['name'] ?? ''}';
    final ip = '${peer?['ipv4'] ?? ''}';
    final target = ip.isEmpty ? name : ip;
    final key = '${node['key']}';
    final online = peer?['online'] == true;
    final routes = peer?['approvedRoutes'] as List? ?? const [];
    final exit = '${widget.status?['exitNode'] ?? ''}';
    final currentExit =
        exit.isNotEmpty &&
        [name, ip, peer?['ipv6'], peer?['nodePublicKey']].contains(exit);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      spacing: 6,
      children: [
        Wrap(
          spacing: 6,
          runSpacing: 6,
          children: [
            if (widget.onPing != null && peer != null)
              CockpitActionButton(
                label: _pingingKey == key ? '…' : tr(context, 'Ping probe'),
                icon: Icons.wifi_tethering_rounded,
                compact: true,
                onPressed: online && target.isNotEmpty && _pingingKey == null
                    ? () => _ping(key, target)
                    : null,
              ),
            if (widget.onApplyExitNode case final setExit?
                when currentExit ||
                    routes.contains('0.0.0.0/0') ||
                    routes.contains('::/0'))
              OutlinedButton(
                style: compactCockpitButtonStyle(context),
                onPressed: widget.busy || (!online && !currentExit)
                    ? null
                    : () => setExit(currentExit ? '' : name, _allowLan, null),
                child: Text(
                  tr(
                    context,
                    currentExit ? 'Clear exit node' : 'Set as exit node',
                  ),
                ),
              ),
            if (widget.onOpenDiagnostics case final open?)
              OutlinedButton(
                style: compactCockpitButtonStyle(context),
                onPressed: () => open(target),
                child: Text(tr(context, 'Diagnostics')),
              ),
          ],
        ),
        if (_pingResults[key] case final result?) LastPeerPing(result: result),
      ],
    );
  }

  Future<void> _ping(String key, String target) async {
    final ping = widget.onPing;
    if (ping == null || _pingingKey != null) return;
    setState(() => _pingingKey = key);
    try {
      final result = await ping(target);
      if (!mounted) return;
      final rtt = result['rttMillis'];
      final latency = rtt is num && rtt.isFinite && rtt >= 0
          ? '${rtt.toStringAsFixed(1)} ms'
          : '—';
      setState(() => _pingResults[key] = '$latency · ${result['via'] ?? '—'}');
    } catch (error) {
      if (mounted) {
        setState(() => _pingResults[key] = describeFailure(context, error));
      }
    } finally {
      if (mounted) setState(() => _pingingKey = null);
    }
  }

  Widget _identityFooter(BuildContext context, Json status) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 9),
        child: DefaultTextStyle.merge(
          style: Theme.of(context).textTheme.bodySmall!,
          child: Wrap(
            spacing: 18,
            runSpacing: 6,
            children: [
              _copyIdentity(context, 'Virtual IPv4', status['ipv4']),
              _copyIdentity(context, 'Virtual IPv6', status['ipv6']),
              _copyIdentity(
                context,
                'Node public key',
                status['selfNodePublicKey'] ?? status['selfNodeKey'],
              ),
              Text('${tr(context, 'Tunnel')}: ${status['tunName'] ?? '—'}'),
              Text('MagicDNS: ${status['magicDNSSuffix'] ?? '—'}'),
              Text('Rev #${status['revision'] ?? '—'}'),
            ],
          ),
        ),
      ),
    );
  }

  Widget _copyIdentity(BuildContext context, String label, Object? raw) {
    final value = raw is String ? raw : '';
    final display = value.length > 42 ? '${value.substring(0, 20)}…' : value;
    return Row(
      mainAxisSize: MainAxisSize.min,
      spacing: 4,
      children: [
        Text('${tr(context, label)}:'),
        if (value.isEmpty)
          const Text('—')
        else
          InkWell(
            onTap: () async {
              await Clipboard.setData(ClipboardData(text: value));
              if (context.mounted) showNotice(context, 'Copied');
            },
            child: Text(
              display,
              style: const TextStyle(fontWeight: FontWeight.w700),
            ),
          ),
      ],
    );
  }
}

class _ExitOrStartCard {
  const _ExitOrStartCard({
    required this.daemonOnline,
    required this.apiUrl,
    required this.selectedExit,
    required this.candidates,
    required this.allowLan,
    required this.exitBypass,
    required this.transportStatus,
    required this.busy,
    required this.onExitChanged,
    required this.onAllowLanChanged,
    required this.onApplyExit,
    required this.onStartDaemon,
    required this.onRetry,
  });

  final bool daemonOnline;
  final String apiUrl;
  final String selectedExit;
  final List<({String value, String label})> candidates;
  final bool allowLan;
  final TextEditingController exitBypass;
  final Json? transportStatus;
  final bool busy;
  final ValueChanged<String> onExitChanged;
  final ValueChanged<bool> onAllowLanChanged;
  final VoidCallback? onApplyExit;
  final VoidCallback? onStartDaemon;
  final VoidCallback onRetry;

  Widget _bypassField(BuildContext context) => TextField(
    controller: exitBypass,
    enabled: !busy,
    decoration: InputDecoration(
      isDense: true,
      labelText: tr(context, 'Direct destinations (IP/CIDR)'),
      hintText: '192.168.100.0/24, 192.168.8.0/24',
      contentPadding: const EdgeInsets.symmetric(horizontal: 9, vertical: 8),
    ),
  );

  Widget _selector(BuildContext context) => DropdownButtonFormField<String>(
    key: ValueKey(selectedExit),
    initialValue: candidates.any((item) => item.value == selectedExit)
        ? selectedExit
        : '',
    isExpanded: true,
    isDense: true,
    decoration: const InputDecoration(
      isDense: true,
      contentPadding: EdgeInsets.symmetric(horizontal: 9, vertical: 6),
    ),
    style: Theme.of(context).textTheme.bodySmall,
    items: [
      for (final item in candidates)
        DropdownMenuItem(
          value: item.value,
          child: Text(tr(context, item.label), overflow: TextOverflow.ellipsis),
        ),
    ],
    onChanged: busy ? null : (value) => onExitChanged(value ?? ''),
  );

  Widget _commandBar(BuildContext context, {required bool wide}) {
    final style = Theme.of(context).textTheme.bodySmall;
    final label = Text(
      tr(context, 'Global exit node'),
      style: style?.copyWith(fontWeight: FontWeight.w700),
    );
    final lan = Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        Checkbox(
          value: allowLan,
          materialTapTargetSize: MaterialTapTargetSize.shrinkWrap,
          visualDensity: VisualDensity.compact,
          onChanged: busy ? null : (value) => onAllowLanChanged(value == true),
        ),
        Text(tr(context, 'Allow local LAN'), style: style),
      ],
    );
    final apply = CockpitActionButton(
      label: tr(context, 'Apply'),
      compact: true,
      onPressed: busy ? null : onApplyExit,
    );
    final listeners = TransportListenerStatus(
      status: transportStatus,
      inline: true,
    );
    return Card(
      child: Padding(
        padding: EdgeInsets.symmetric(horizontal: wide ? 18 : 12, vertical: 9),
        child: onApplyExit == null
            ? listeners
            : wide
            ? Row(
                spacing: 10,
                children: [
                  label,
                  Expanded(child: _selector(context)),
                  lan,
                  apply,
                  Expanded(child: _bypassField(context)),
                  Flexible(child: listeners),
                ],
              )
            : Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                spacing: 5,
                children: [
                  Wrap(
                    alignment: WrapAlignment.spaceBetween,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    children: [label, lan],
                  ),
                  Row(
                    spacing: 7,
                    children: [
                      Expanded(child: _selector(context)),
                      apply,
                    ],
                  ),
                  _bypassField(context),
                  listeners,
                ],
              ),
      ),
    );
  }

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

    return _commandBar(context, wide: false);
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

    final scale = MediaQuery.textScalerOf(context).scale(12) / 12;
    return _commandBar(context, wide: scale <= 1.2);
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
    final name = '${peer['name'] ?? peer['hostname'] ?? peer['ipv4'] ?? ''}';
    final isExit = routes.contains('0.0.0.0/0') || routes.contains('::/0');
    final isCurrent =
        current.isNotEmpty &&
        [
          name,
          peer['ipv4'],
          peer['ipv6'],
          peer['nodePublicKey'],
        ].contains(current);
    if (!isExit && !isCurrent) continue;
    final ip = '${peer['ipv4'] ?? ''}';
    final rtt = (peer['rttMillis'] as num?)?.toDouble();
    final suffix = rtt != null && rtt > 0
        ? ' · ${rtt.toStringAsFixed(0)} ms'
        : '';
    out.add((
      value: isCurrent ? current : (name.isNotEmpty ? name : ip),
      label: '${name.isNotEmpty ? name : ip} ($ip)$suffix',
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
  final centerPublicKey = status['centerNodeKey'];
  String? centerKey;
  if (centerPublicKey is String &&
      centerPublicKey.isNotEmpty &&
      centerPublicKey == status['selfNodePublicKey']) {
    centerKey = selfKey;
  }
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
    if (centerPublicKey is String &&
        centerPublicKey.isNotEmpty &&
        peer['nodePublicKey'] == centerPublicKey) {
      centerKey = key;
    }
    nodes.add({
      'key': key,
      'name': '${peer['name'] ?? peer['hostname'] ?? key}',
      'online': peer['online'] == true,
      'ip': '${peer['ipv4'] ?? ''}',
      'canRelay': peer['canRelay'] == true,
      'activePath': peer['activePath'],
      'localPeer': peer,
    });
    final path = '${peer['activePath'] ?? ''}';
    if (peer['online'] == true &&
        (path.startsWith('direct-') ||
            path == 'peer-relay' ||
            (path == 'relay' && status['centerRelaySignalingOnly'] != true))) {
      final proto = path.startsWith('direct-') ? path.substring(7) : path;
      links.add({
        'a': selfKey,
        'b': key,
        'proto': proto,
        'rttMs': peer['rttMillis'],
        'loss': peer['lossRate'],
        'pathDelivery': peer['pathDelivery'],
        'reversePathDelivery': peer['reversePathDelivery'],
        'pathLoad': peer['pathLoad'],
        'reversePathLoad': peer['reversePathLoad'],
      });
    }
  }
  return {'nodes': nodes, 'links': links, 'centerNodeKey': ?centerKey};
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
