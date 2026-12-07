import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import 'theme.dart';

/// Displays an explanation dialog when this device is approved as an exit node
/// (`0.0.0.0/0` / `::/0`) and either automatically cleared a previous external
/// global exit node (`clearedExitNode`) or blocked a manual attempt to select
/// another global exit node (`attemptedExitNode`).
Future<void> showSelfExitConflictDialog(
  BuildContext context, {
  String clearedExitNode = '',
  String attemptedExitNode = '',
}) async {
  await showDialog<void>(
    context: context,
    builder: (dialogContext) => _SelfExitConflictDialog(
      clearedExitNode: clearedExitNode,
      attemptedExitNode: attemptedExitNode,
    ),
  );
}

class _SelfExitConflictDialog extends StatelessWidget {
  const _SelfExitConflictDialog({
    required this.clearedExitNode,
    required this.attemptedExitNode,
  });

  final String clearedExitNode;
  final String attemptedExitNode;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final theme = Theme.of(context);
    final cleared = clearedExitNode.trim();
    final attempted = attemptedExitNode.trim();
    final isAutoCleared = cleared.isNotEmpty;

    final titleText = tr(
      context,
      isAutoCleared
          ? 'This device is now an exit node'
          : 'Cannot use another global exit node',
    );
    final highlightLabel = isAutoCleared
        ? '${tr(context, 'Previous global exit node')}: $cleared'
        : attempted.isNotEmpty
        ? '${tr(context, 'Blocked target exit node')}: $attempted'
        : '';

    return AlertDialog(
      title: Row(
        spacing: 10,
        children: [
          Icon(
            isAutoCleared
                ? Icons.warning_amber_rounded
                : Icons.gpp_maybe_outlined,
            size: 22,
            color: p.warn,
          ),
          Expanded(
            child: Text(
              titleText,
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
              if (highlightLabel.isNotEmpty)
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
                          highlightLabel,
                          style: theme.textTheme.bodySmall?.copyWith(
                            fontWeight: FontWeight.w600,
                            color: p.ink,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
              if (isAutoCleared) ...[
                _ConflictExplainCard(
                  icon: Icons.swap_horiz_rounded,
                  accent: p.warn,
                  title: tr(context, 'External exit node automatically cleared'),
                  body: tr(
                    context,
                    'The Control Center approved this device as an exit node (0.0.0.0/0 / ::/0). To avoid routing conflicts, loops, or blocking local sub2proxy and exit traffic, AckTier automatically switched this device back to direct broadband and disarmed disconnect blocking.',
                  ),
                ),
                _ConflictExplainCard(
                  icon: Icons.tune_rounded,
                  accent: p.teal,
                  title: tr(context, 'How to use another exit node later'),
                  body: tr(
                    context,
                    'Revoke this device\'s default-route (0.0.0.0/0 / ::/0) approval in the Control Center first, then select another global exit node here.',
                  ),
                ),
              ] else ...[
                _ConflictExplainCard(
                  icon: Icons.block_rounded,
                  accent: p.warn,
                  title: tr(context, 'Exit node mutual exclusion'),
                  body: tr(
                    context,
                    'This device is currently approved as an exit node (0.0.0.0/0 / ::/0) and cannot simultaneously route its own traffic through another global exit node.',
                  ),
                ),
                _ConflictExplainCard(
                  icon: Icons.tune_rounded,
                  accent: p.teal,
                  title: tr(context, 'How to switch to another exit node'),
                  body: tr(
                    context,
                    'Disable this device\'s exit-node route (0.0.0.0/0 / ::/0) approval in the Control Center first, then choose another global exit node.',
                  ),
                ),
              ],
            ],
          ),
        ),
      ),
      actions: [
        FilledButton(
          onPressed: () => Navigator.of(context).pop(),
          child: Text(tr(context, 'Got it')),
        ),
      ],
    );
  }
}

class _ConflictExplainCard extends StatelessWidget {
  const _ConflictExplainCard({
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
