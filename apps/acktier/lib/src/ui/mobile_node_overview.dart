import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import 'cockpit_widgets.dart';
import 'device_labels.dart';
import 'local_node_enrollment.dart';
import 'nat_labels.dart';
import 'netmap_path.dart';
import 'p2p_mesh_badges.dart';
import 'shared.dart';
import 'transport_listeners_panel.dart';

/// Presentational mobile overview. The caller owns status and VPN commands.
class MobileNodeOverview extends StatelessWidget {
  const MobileNodeOverview({
    super.key,
    required this.status,
    this.showExitInfo = true,
    this.busy = false,
    this.failure,
    this.onConnect,
    this.onDisconnect,
    this.onRetryEnrollment,
    this.onRefresh,
    this.enrollment,
    this.decentralized,
  });

  final Json? status;
  final bool showExitInfo;
  final bool busy;
  final Object? failure;
  final VoidCallback? onConnect;
  final VoidCallback? onDisconnect;
  final VoidCallback? onRetryEnrollment;
  final VoidCallback? onRefresh;
  final Widget? enrollment;
  final Widget? decentralized;

  @override
  Widget build(BuildContext context) {
    final connected =
        status?['connected'] == true && status?['authorized'] == true;
    final running = status?['running'] == true;
    final starting = status?['starting'] == true;
    final ready = status?['ready'] == true;
    final pending = status?['pending'] == true;
    final config = connected ? (status?['interface'] as Json?) : null;
    final liveNode = status?['nodeStatus'] as Json?;
    final node = connected ? liveNode : null;
    final nodeKey = status?['nodeKey'] as String?;
    final server = status?['serverUrl'] as String? ?? '—';
    final errorCode = status?['errorCode'];
    final localizedFailure =
        failure ??
        (errorCode is String
            ? AppFailure(errorCode, status?['errorDetail'] as String?)
            : null);
    final (vpnState, vpnTone) = switch ((connected, starting, running)) {
      (true, _, _) => ('VPN connected', PillTone.ok),
      (_, true, _) => ('Starting VPN', PillTone.info),
      (_, _, true) => ('Waiting for control', PillTone.info),
      _ => ('VPN disconnected', PillTone.neutral),
    };
    final enrollmentState = pending
        ? 'Waiting for approval'
        : ready
        ? 'Enrollment saved'
        : 'Not joined to a center';
    final routes = (config?['routes'] as List? ?? const []).where(
      (route) => showExitInfo || !isDefaultRoute(route),
    );
    final peers = (node?['peers'] as List? ?? const [])
        .whereType<Json>()
        .toList();
    final onlinePeers = peers.where((peer) => peer['online'] == true).length;
    final relayRtt = (node?['centerRelayRttMs'] as num?)?.toDouble() ?? 0;
    final relayConnected = node?['relayConnected'] == true;
    final controlViaRelay = netMapRelayName(node);
    final mapPath = netMapPathLabel(context, node);
    final nat = node?['nat'] as Map?;
    var totalBytes = (node?['peerRelayedBytes'] as num?)?.toInt();
    for (final peer in peers) {
      final rx = (peer['rxBytes'] as num?)?.toInt();
      final tx = (peer['txBytes'] as num?)?.toInt();
      if (totalBytes == null || rx == null || tx == null) {
        totalBytes = null;
        break;
      }
      totalBytes += rx + tx;
    }

    return AppPage(
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 8,
              children: [
                CockpitPanelHeader(
                  icon: Icons.shield_outlined,
                  title: 'Mobile node',
                  subtitle:
                      'Only AckTier peers and approved subnets use the VPN.',
                  trailing: status == null
                      ? null
                      : CockpitStatusPill(
                          label: tr(context, vpnState),
                          tone: vpnTone,
                          dot: connected || starting,
                          compact: true,
                        ),
                ),
                if (!connected && (pending || ready))
                  NodeOnboardingStepper(
                    activeStep: ready ? 2 : 1,
                    step3Label: 'Connect VPN',
                  ),
                Wrap(
                  spacing: 12,
                  runSpacing: 4,
                  children: [
                    Text(
                      status == null
                          ? 'VPN: ${tr(context, 'Unknown')}'
                          : tr(context, vpnState),
                    ),
                    Text(
                      '${tr(context, 'Enrollment')}: ${tr(context, status == null ? 'Unknown' : enrollmentState)}',
                    ),
                    NetworkModeBadge(status: liveNode ?? status),
                    if (mapPath != null)
                      CockpitStatusPill(
                        label: mapPath,
                        tone: controlViaRelay.isEmpty
                            ? PillTone.neutral
                            : PillTone.warn,
                        compact: true,
                      ),
                  ],
                ),
                Text('${tr(context, 'Saved center URL')}: $server'),
                if (liveNode != null) TransportListenerStatus(status: liveNode),
                if (nodeKey != null && nodeKey.isNotEmpty && !connected)
                  DevicePublicKeyBanner(nodeKey: nodeKey, highlight: pending),
                if (config != null)
                  Wrap(
                    spacing: 10,
                    runSpacing: 8,
                    children: [
                      for (final family in ['IPv4', 'IPv6'])
                        if (config[family.toLowerCase()]
                            case final String address when address.isNotEmpty)
                          InkWell(
                            borderRadius: BorderRadius.circular(8),
                            onTap: () async {
                              await Clipboard.setData(
                                ClipboardData(text: address.split('/').first),
                              );
                              if (context.mounted) {
                                showNotice(context, 'Copied');
                              }
                            },
                            child: Text('$family: ${address.split('/').first}'),
                          ),
                      if (routes.isNotEmpty)
                        CockpitStatusPill(
                          label: '${routes.length} ${tr(context, 'subnets')}',
                          tone: PillTone.info,
                          compact: true,
                        ),
                    ],
                  ),
                if (busy || starting) const LinearProgressIndicator(),
                if (localizedFailure != null) FailureText(localizedFailure),
                ButtonRow(
                  children: [
                    if (onConnect != null &&
                        ready &&
                        !pending &&
                        !running &&
                        !starting)
                      FilledButton.icon(
                        onPressed: busy ? null : onConnect,
                        icon: const Icon(Icons.lock_outline_rounded),
                        label: Text(tr(context, 'Connect VPN')),
                      ),
                    if (onRetryEnrollment != null &&
                        pending &&
                        !running &&
                        !starting)
                      FilledButton.icon(
                        onPressed: busy ? null : onRetryEnrollment,
                        icon: const Icon(Icons.verified_outlined),
                        label: Text(tr(context, 'Retry enrollment')),
                      ),
                    if (onDisconnect != null && (running || starting))
                      OutlinedButton(
                        onPressed: busy ? null : onDisconnect,
                        child: Text(tr(context, 'Disconnect')),
                      ),
                    if (onRefresh != null)
                      TextButton(
                        onPressed: busy ? null : onRefresh,
                        child: Text(tr(context, 'Refresh')),
                      ),
                  ],
                ),
              ],
            ),
          ),
        ),
        if (node != null)
          Card(
            child: CockpitResponsiveGrid(
              minItemWidth: 150,
              maxColumns: 3,
              spacing: 0,
              children: [
                CockpitKpiCard(
                  framed: false,
                  dense: true,
                  icon: Icons.layers_outlined,
                  label: tr(context, 'Online mesh nodes'),
                  value: '$onlinePeers / ${peers.length}',
                  tone: PillTone.ok,
                ),
                CockpitKpiCard(
                  framed: false,
                  dense: true,
                  icon: Icons.bolt_rounded,
                  label: tr(context, 'Center relay RTT'),
                  value: relayConnected && relayRtt > 0
                      ? '${relayRtt.toStringAsFixed(1)} ms'
                      : '—',
                  badge: controlViaRelay.isNotEmpty
                      ? CockpitStatusPill(
                          label: '${tr(context, 'Via')} $controlViaRelay',
                          tone: PillTone.warn,
                          compact: true,
                        )
                      : null,
                  subtitle: controlViaRelay.isNotEmpty
                      ? '${tr(context, 'Control via')} $controlViaRelay'
                      : nat == null
                      ? null
                      : '${tr(context, 'Local IPv4 NAT')}: ${natTypeLabel(context, nat)}',
                  subtitleMaxLines: 3,
                  tone: relayConnected ? PillTone.info : PillTone.neutral,
                ),
                CockpitKpiCard(
                  framed: false,
                  dense: true,
                  icon: Icons.swap_vert_rounded,
                  label: tr(context, 'Total traffic'),
                  value: totalBytes == null
                      ? '—'
                      : formatBytesCompact(totalBytes),
                  tone: PillTone.ok,
                ),
              ],
            ),
          ),
        ?enrollment,
        ?decentralized,
      ],
    );
  }
}
