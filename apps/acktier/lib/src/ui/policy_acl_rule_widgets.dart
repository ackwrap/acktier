import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import 'cockpit_widgets.dart';
import 'theme.dart';

class AclPresetPill extends StatelessWidget {
  const AclPresetPill({super.key, required this.label, required this.onTap});

  final String label;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    return ActionChip(
      label: Text(
        label,
        style: TextStyle(
          fontSize: 12,
          color: p.teal,
          fontWeight: FontWeight.w600,
        ),
      ),
      onPressed: onTap,
    );
  }
}

class AclRulePreviewCard extends StatelessWidget {
  const AclRulePreviewCard({
    super.key,
    required this.action,
    required this.proto,
    required this.srcText,
    required this.dstText,
    required this.reach,
  });

  final String action;
  final String proto;
  final String srcText;
  final String dstText;
  final String reach;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final isDrop = action == 'drop';
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      decoration: BoxDecoration(
        color: p.cardSubtle,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(
          color: (isDrop ? p.danger : p.ok).withValues(alpha: .45),
        ),
      ),
      child: Wrap(
        spacing: 8,
        runSpacing: 6,
        crossAxisAlignment: WrapCrossAlignment.center,
        children: [
          CockpitStatusPill(
            label: tr(context, isDrop ? 'Deny' : 'Allow'),
            tone: isDrop ? PillTone.danger : PillTone.ok,
            dot: true,
            compact: true,
          ),
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 2),
            decoration: BoxDecoration(
              color: p.card,
              borderRadius: BorderRadius.circular(6),
              border: Border.all(color: p.border),
            ),
            child: Text(
              proto == '*' ? 'ANY' : proto.toUpperCase(),
              style: const TextStyle(
                fontFamily: 'monospace',
                fontSize: 11.5,
                fontWeight: FontWeight.w700,
              ),
            ),
          ),
          Text(
            '$srcText  →  $dstText',
            style: Theme.of(context).textTheme.bodySmall
                ?.copyWith(fontWeight: FontWeight.w600),
          ),
          Text(
            '${tr(context, 'Scope')}: $reach',
            style: Theme.of(context).textTheme.labelSmall
                ?.copyWith(color: p.muted),
          ),
        ],
      ),
    );
  }
}

class AclCategoryRow extends StatelessWidget {
  const AclCategoryRow({
    super.key,
    required this.label,
    required this.children,
  });

  final String label;
  final List<Widget> children;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: 4,
      children: [
        Text(
          label,
          style: Theme.of(context).textTheme.labelSmall
              ?.copyWith(color: p.muted, fontWeight: FontWeight.w600),
        ),
        Wrap(spacing: 6, runSpacing: 6, children: children),
      ],
    );
  }
}
