import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import 'theme.dart';

/// Displays a detailed explanation modal before arming the persistent
/// fail-closed kill-switch (`ExitNoFallback`). Returns true only if the user
/// explicitly confirms enabling fail-closed mode.
Future<bool> showExitNoFallbackConfirmDialog(
  BuildContext context, {
  required String exitNode,
}) async {
  final result = await showDialog<bool>(
    context: context,
    builder: (dialogContext) =>
        _ExitNoFallbackConfirmDialog(exitNode: exitNode),
  );
  return result == true;
}

class _ExitNoFallbackConfirmDialog extends StatelessWidget {
  const _ExitNoFallbackConfirmDialog({required this.exitNode});

  final String exitNode;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final theme = Theme.of(context);
    return AlertDialog(
      title: Row(
        spacing: 10,
        children: [
          Icon(Icons.gpp_maybe_outlined, size: 22, color: p.warn),
          Expanded(
            child: Text(
              tr(context, 'Enable "Block fallback to direct Internet"?'),
              style: theme.textTheme.titleMedium?.copyWith(
                fontWeight: FontWeight.w700,
              ),
            ),
          ),
        ],
      ),
      content: SizedBox(
        width: 500,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            spacing: 12,
            children: [
              if (exitNode.trim().isNotEmpty)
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
                          '${tr(context, 'Current global exit node')}: ${exitNode.trim()}',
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
                  'When enabled, if the exit node goes offline, an intermediate relay hop fails, the control stream drops, or acktierd restarts/crashes, the OS-level kill-switch will keep dropping all direct public Internet traffic instead of falling back to local broadband.',
                ),
              ),
              _ExplainCard(
                icon: Icons.verified_user_outlined,
                accent: p.teal,
                title: tr(context, 'What remains reachable'),
                body: tr(
                  context,
                  'Loopback (localhost), allowed local LAN (such as SSH or router management), your explicit Direct Bypass IP/CIDR list, and AckTier encrypted underlay traffic stay reachable.',
                ),
              ),
              _ExplainCard(
                icon: Icons.restart_alt_rounded,
                accent: p.muted,
                title: tr(context, 'How to restore direct Internet'),
                body: tr(
                  context,
                  'Disable this switch or switch the Global Exit Node back to Direct local broadband at any time. The kill-switch disarms immediately without restarting.',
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
    required this.body,
  });

  final IconData icon;
  final Color accent;
  final String title;
  final String body;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final theme = Theme.of(context);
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
                Text(
                  body,
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: p.muted,
                    height: 1.4,
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
