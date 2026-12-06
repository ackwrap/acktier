import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart' show Json;
import '../services/local_node.dart'
    show decentralizedInfo, isDecentralizedStatus;
import 'cockpit_widgets.dart';
import 'theme.dart';

/// Returns a localized short label and full explanation for a peer's
/// `directBlockReason` field (`dual_ipv4_symmetric_nat`, `udp_blocked`, etc.).
({String badge, String detail})? peerDirectBlockDiagnostic(
  BuildContext context,
  String? reason,
) {
  final normalized = (reason ?? '').trim();
  return switch (normalized) {
    'dual_ipv4_symmetric_nat' => (
      badge: tr(context, 'Symmetric NAT blocked'),
      detail: tr(
        context,
        'Both peers are behind IPv4-only Symmetric NAT. Direct connection requires IPv6 or a third relay peer.',
      ),
    ),
    'udp_blocked' => (
      badge: tr(context, 'UDP blocked'),
      detail: tr(
        context,
        'UDP traffic is blocked on this path. Enable IPv6, TCP/TLS transport, or a relay peer.',
      ),
    ),
    _ => null,
  };
}

/// Renders a localized warning badge and diagnostic subtitle when a peer cannot
/// establish a direct path due to NAT or UDP restrictions.
class PeerDirectBlockBadge extends StatelessWidget {
  const PeerDirectBlockBadge({
    super.key,
    required this.reason,
    this.compact = false,
  });

  final String? reason;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final diag = peerDirectBlockDiagnostic(context, reason);
    if (diag == null) return const SizedBox.shrink();
    final p = CockpitPalette.of(context);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      mainAxisSize: MainAxisSize.min,
      spacing: 3,
      children: [
        Tooltip(
          message: diag.detail,
          child: CockpitStatusPill(
            label: diag.badge,
            tone: PillTone.warn,
            icon: Icons.warning_amber_rounded,
            compact: true,
          ),
        ),
        Text(
          diag.detail,
          maxLines: compact ? 2 : 3,
          overflow: TextOverflow.ellipsis,
          style: Theme.of(context).textTheme.bodySmall?.copyWith(
            fontSize: 11.5,
            color: p.warn,
            height: 1.25,
          ),
        ),
      ],
    );
  }
}

/// Renders status pills summarizing Decentralized (Zero-Center) mode in
/// desktop and mobile overview headers.
class NetworkModeBadge extends StatelessWidget {
  const NetworkModeBadge({super.key, required this.status});

  final Json? status;

  @override
  Widget build(BuildContext context) {
    if (!isDecentralizedStatus(status)) return const SizedBox.shrink();
    final info = decentralizedInfo(status);
    final isAdmin = info?['isAdmin'] == true;
    final pendingApproval = info?['pendingApproval'] == true;
    final policyVersion = (info?['policyVersion'] as num?)?.toInt() ?? 0;
    final pendingJoins = (info?['pendingJoins'] as List? ?? const [])
        .whereType<Json>()
        .length;
    final roleLabel = tr(context, isAdmin ? 'Admin' : 'Member');
    final roleVersion = policyVersion > 0
        ? '$roleLabel · v$policyVersion'
        : roleLabel;

    return Wrap(
      spacing: 6,
      runSpacing: 6,
      crossAxisAlignment: WrapCrossAlignment.center,
      children: [
        CockpitStatusPill(
          label: tr(context, 'Zero-Center P2P'),
          tone: PillTone.info,
          icon: Icons.hub_outlined,
          compact: true,
        ),
        CockpitStatusPill(
          label: roleVersion,
          tone: isAdmin ? PillTone.ok : PillTone.neutral,
          compact: true,
        ),
        if (pendingApproval)
          CockpitStatusPill(
            label: tr(context, 'Pending approval'),
            tone: PillTone.warn,
            dot: true,
            compact: true,
          ),
        if (isAdmin && pendingJoins > 0)
          CockpitStatusPill(
            label: '$pendingJoins ${tr(context, 'pending joins')}',
            tone: PillTone.warn,
            dot: true,
            compact: true,
          ),
      ],
    );
  }
}
