import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import 'theme.dart';

/// Displays a detailed explanation modal before arming the highest exit
/// protection tier (`blockDirectBypass: true, exitNoFallback: true`).
/// Returns true only if the user explicitly confirms enabling fail-closed mode.
Future<bool> showExitNoFallbackConfirmDialog(
  BuildContext context, {
  required String exitNode,
  bool allowLan = true,
  List<String> exitBypass = const [],
  List<String> exitBypassDomains = const [],
  bool exitBypassCn = false,
}) async {
  final result = await showDialog<bool>(
    context: context,
    builder: (dialogContext) => _ExitNoFallbackConfirmDialog(
      exitNode: exitNode,
      allowLan: allowLan,
      exitBypass: exitBypass,
      exitBypassDomains: exitBypassDomains,
      exitBypassCn: exitBypassCn,
    ),
  );
  return result == true;
}

class _ExitNoFallbackConfirmDialog extends StatelessWidget {
  const _ExitNoFallbackConfirmDialog({
    required this.exitNode,
    required this.allowLan,
    required this.exitBypass,
    this.exitBypassDomains = const [],
    this.exitBypassCn = false,
  });

  final String exitNode;
  final bool allowLan;
  final List<String> exitBypass;
  final List<String> exitBypassDomains;
  final bool exitBypassCn;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final theme = Theme.of(context);
    final trimmedExit = exitNode.trim();
    final bypassItems = exitBypass
        .map((item) => item.trim())
        .where((item) => item.isNotEmpty)
        .toList(growable: false);
    final lanSummary = tr(
      context,
      allowLan ? 'Local LAN: Allowed' : 'Local LAN: Blocked',
    );
    final bypassSummary = bypassItems.isEmpty
        ? tr(context, 'Direct bypass (IP/CIDR): None configured')
        : '${tr(context, 'Direct bypass (IP/CIDR)')}: ${bypassItems.join(', ')}';
    final domainTokens = <String>[
      if (exitBypassCn) tr(context, 'CN'),
      ...exitBypassDomains
          .map((item) => item.trim())
          .where((item) => item.isNotEmpty),
    ];
    final domainSummary = domainTokens.isEmpty
        ? null
        : '${tr(context, 'Direct bypass (domains / CN)')}: ${domainTokens.join(', ')}';

    return AlertDialog(
      title: Row(
        spacing: 10,
        children: [
          Icon(Icons.gpp_maybe_outlined, size: 22, color: p.warn),
          Expanded(
            child: Text(
              tr(
                context,
                'Enable "Block bypass and block direct fallback"?',
              ),
              style: theme.textTheme.titleMedium?.copyWith(
                fontWeight: FontWeight.w700,
              ),
            ),
          ),
        ],
      ),
      content: SizedBox(
        width: 520,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            spacing: 12,
            children: [
              if (trimmedExit.isNotEmpty)
                Container(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 12,
                    vertical: 8,
                  ),
                  decoration: BoxDecoration(
                    color: p.cardSubtle,
                    borderRadius: BorderRadius.circular(10),
                    border: Border.all(color: p.border),
                  ),
                  child: Row(
                    spacing: 8,
                    children: [
                      Icon(Icons.alt_route_rounded, size: 16, color: p.teal),
                      Expanded(
                        child: Text(
                          '${tr(context, 'Current global exit node')}: $trimmedExit',
                          style: theme.textTheme.bodySmall?.copyWith(
                            fontWeight: FontWeight.w600,
                            color: p.ink,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
              _ExplainCard(
                icon: Icons.block_rounded,
                accent: p.warn,
                title: tr(context, 'Block fallback to local broadband'),
                body: tr(
                  context,
                  'Includes runtime bypass blocking. If the exit node goes offline, an intermediate relay hop fails, the control stream drops, or acktierd restarts/crashes, the OS-level kill-switch will keep dropping direct public Internet traffic instead of falling back to local broadband.',
                ),
              ),
              _ExplainCard(
                icon: Icons.verified_user_outlined,
                accent: p.teal,
                title: tr(context, 'What remains reachable'),
                bullets: [
                  tr(
                    context,
                    'Loopback (localhost) and AckTier encrypted underlay',
                  ),
                  lanSummary,
                  bypassSummary,
                  ?domainSummary,
                ],
              ),
              _ExplainCard(
                icon: Icons.restart_alt_rounded,
                accent: p.muted,
                title: tr(context, 'How to disarm protection'),
                body: tr(
                  context,
                  'Switch "Exit protection" to "Off" or "Block bypass while connected", or switch "Global exit node" back to Direct local broadband at any time. Protection disarms immediately without restarting.',
                ),
              ),
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(context).pop(false),
          child: Text(tr(context, 'Cancel')),
        ),
        FilledButton.icon(
          onPressed: () => Navigator.of(context).pop(true),
          icon: const Icon(Icons.shield_outlined, size: 16),
          label: Text(tr(context, 'Confirm enable')),
        ),
      ],
    );
  }
}

class _ExplainCard extends StatelessWidget {
  const _ExplainCard({
    required this.icon,
    required this.accent,
    required this.title,
    this.body,
    this.bullets = const [],
  });

  final IconData icon;
  final Color accent;
  final String title;
  final String? body;
  final List<String> bullets;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final theme = Theme.of(context);
    final bodyStyle = theme.textTheme.bodySmall?.copyWith(
      color: p.muted,
      height: 1.4,
    );
    return Container(
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: p.cardSubtle.withValues(alpha: 0.75),
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: p.border),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        spacing: 10,
        children: [
          Padding(
            padding: const EdgeInsets.only(top: 1),
            child: Icon(icon, size: 18, color: accent),
          ),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              spacing: 4,
              children: [
                Text(
                  title,
                  style: theme.textTheme.titleSmall?.copyWith(
                    fontWeight: FontWeight.w600,
                    fontSize: 13,
                  ),
                ),
                if (body case final text?) Text(text, style: bodyStyle),
                for (final item in bullets)
                  Text('• $item', style: bodyStyle),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
