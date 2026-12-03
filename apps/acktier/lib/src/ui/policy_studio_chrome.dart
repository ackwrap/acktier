import 'dart:math' as math;

import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import 'cockpit_charts.dart';
import 'cockpit_widgets.dart';
import 'theme.dart';

/// Top 5 floating Policy & ACL KPI cards with Sparklines and MiniBars,
/// matching the reference Policy & ACL Cockpit header.
class PolicyTopKpisBar extends StatelessWidget {
  const PolicyTopKpisBar({
    super.key,
    required this.statusLabel,
    required this.statusSubtitle,
    required this.statusTone,
    required this.ruleCount,
    required this.allowCount,
    required this.denyCount,
    required this.groupCount,
    required this.hostCount,
    required this.memberCount,
    required this.totalHits,
    required this.dropHits,
  });

  final String statusLabel;
  final String statusSubtitle;
  final PillTone statusTone;
  final int ruleCount;
  final int allowCount;
  final int denyCount;
  final int groupCount;
  final int hostCount;
  final int memberCount;
  final int? totalHits;
  final int? dropHits;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final total = totalHits;
    final drops = dropHits;
    final hasCounters = total != null && drops != null;
    final allowHits = hasCounters ? math.max(0, total - drops) : null;
    final blockRate = hasCounters && total > 0 ? (drops / total) * 100 : 0.0;
    final allowRatio = ruleCount > 0 ? allowCount / ruleCount : 0.0;

    return CockpitResponsiveGrid(
      minItemWidth: 205,
      maxColumns: 5,
      spacing: 12,
      children: [
        CockpitKpiCard(
          icon: Icons.verified_user_outlined,
          label: tr(context, 'Policy status'),
          value: statusLabel,
          tone: statusTone,
          subtitle: statusSubtitle,
          trailingVisual: CockpitRingGauge(
            progress: statusTone == PillTone.danger ? 0.25 : 1.0,
            label: statusLabel,
            color: statusTone == PillTone.danger ? p.danger : p.ok,
            size: 42,
          ),
        ),
        CockpitKpiCard(
          icon: Icons.inventory_2_outlined,
          label: tr(context, 'ACL rules'),
          value: '$ruleCount',
          tone: PillTone.ok,
          subtitle:
              '${tr(context, 'Allow')} $allowCount · ${tr(context, 'Deny')} $denyCount',
          trailingVisual: CockpitRingGauge(
            progress: allowRatio,
            label: '$ruleCount',
            color: p.teal,
            size: 42,
          ),
        ),
        CockpitKpiCard(
          icon: Icons.groups_outlined,
          label: tr(context, 'Groups & hosts'),
          value: '$groupCount / $hostCount',
          tone: PillTone.info,
          subtitle:
              '${tr(context, 'Members')} $memberCount · ${tr(context, 'hosts')} $hostCount',
        ),
        CockpitKpiCard(
          icon: Icons.swap_horiz_rounded,
          label: tr(context, 'Gateway & ACL'),
          value: total == null ? '—' : _fmtNum(total),
          tone: PillTone.ok,
          subtitle: allowHits == null || drops == null
              ? null
              : '${tr(context, 'Allow')} ${_fmtNum(allowHits)} · ${tr(context, 'Drop')} ${_fmtNum(drops)}',
        ),
        CockpitKpiCard(
          icon: Icons.shield_outlined,
          label: tr(context, 'Block rate'),
          value: hasCounters ? '${blockRate.toStringAsFixed(2)}%' : '—',
          tone: blockRate > 5 ? PillTone.warn : PillTone.ok,
          subtitle: '${tr(context, 'Deny')} $denyCount ${tr(context, 'rules')}',
        ),
      ],
    );
  }

  String _fmtNum(int n) {
    final s = '$n';
    final b = StringBuffer();
    for (var i = 0; i < s.length; i++) {
      if (i > 0 && (s.length - i) % 3 == 0) b.write(',');
      b.write(s[i]);
    }
    return b.toString();
  }
}

/// 3-column workbench layout for Policy & ACL Studio:
/// Left Rail (Nav + Quick Actions) | Center Main Stage | Right Telemetry Rail.
class PolicyThreeColumnFrame extends StatelessWidget {
  const PolicyThreeColumnFrame({
    super.key,
    required this.selectedIndex,
    required this.navItems,
    required this.onSelectIndex,
    required this.onAddRule,
    required this.onQuickWizard,
    this.onImportPolicy,
    this.onPrimaryPublish,
    this.primaryPublishLabel = 'Sign and publish from this node',
    required this.centerStage,
    required this.rules,
    required this.totalHits,
    required this.dropHits,
    required this.version,
  });

  final int selectedIndex;
  final List<({IconData icon, String label})> navItems;
  final ValueChanged<int> onSelectIndex;
  final VoidCallback onAddRule;
  final VoidCallback onQuickWizard;
  final VoidCallback? onImportPolicy;
  final VoidCallback? onPrimaryPublish;
  final String primaryPublishLabel;
  final Widget centerStage;
  final List<Json> rules;
  final int? totalHits;
  final int? dropHits;
  final int version;

  @override
  Widget build(BuildContext context) => LayoutBuilder(
    builder: (context, constraints) {
      final w = constraints.maxWidth;
      final showLeft = w >= 1060;
      final showRight = w >= 1220;
      if (!showLeft) return centerStage;

      return Padding(
        padding: const EdgeInsets.fromLTRB(18, 8, 18, 12),
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: desktopContentWidth),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              spacing: 14,
              children: [
                SizedBox(
                  width: 202,
                  child: SingleChildScrollView(
                    child: _LeftStudioRail(
                      selectedIndex: selectedIndex,
                      navItems: navItems,
                      onSelectIndex: onSelectIndex,
                      onAddRule: onAddRule,
                      onQuickWizard: onQuickWizard,
                      onImportPolicy: onImportPolicy,
                      onPrimaryPublish: onPrimaryPublish,
                      primaryPublishLabel: primaryPublishLabel,
                    ),
                  ),
                ),
                Expanded(child: centerStage),
                if (showRight)
                  SizedBox(
                    width: 282,
                    child: SingleChildScrollView(
                      child: _RightTelemetryRail(
                        rules: rules,
                        totalHits: totalHits,
                        dropHits: dropHits,
                        version: version,
                      ),
                    ),
                  ),
              ],
            ),
          ),
        ),
      );
    },
  );
}

class _LeftStudioRail extends StatelessWidget {
  const _LeftStudioRail({
    required this.selectedIndex,
    required this.navItems,
    required this.onSelectIndex,
    required this.onAddRule,
    required this.onQuickWizard,
    required this.onImportPolicy,
    required this.onPrimaryPublish,
    required this.primaryPublishLabel,
  });

  final int selectedIndex;
  final List<({IconData icon, String label})> navItems;
  final ValueChanged<int> onSelectIndex;
  final VoidCallback onAddRule;
  final VoidCallback onQuickWizard;
  final VoidCallback? onImportPolicy;
  final VoidCallback? onPrimaryPublish;
  final String primaryPublishLabel;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: 12,
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(12),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 4,
              children: [
                Padding(
                  padding: const EdgeInsets.fromLTRB(8, 4, 8, 6),
                  child: Text(
                    tr(context, 'Policy and ACL'),
                    style: Theme.of(context).textTheme.titleSmall
                        ?.copyWith(fontWeight: FontWeight.w700),
                  ),
                ),
                for (var i = 0; i < navItems.length; i++)
                  _LeftNavTile(
                    icon: navItems[i].icon,
                    label: navItems[i].label,
                    selected: i == selectedIndex,
                    onTap: () => onSelectIndex(i),
                  ),
              ],
            ),
          ),
        ),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(12),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 8,
              children: [
                Padding(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 4,
                    vertical: 2,
                  ),
                  child: Text(
                    tr(context, 'Quick actions'),
                    style: Theme.of(context).textTheme.labelMedium
                        ?.copyWith(color: p.muted),
                  ),
                ),
                _QuickRailButton(
                  icon: Icons.add_rounded,
                  label: tr(context, 'Add ACL rule'),
                  accent: p.teal,
                  onTap: onAddRule,
                ),
                _QuickRailButton(
                  icon: Icons.auto_fix_high_rounded,
                  label: tr(context, 'Quick rule wizard'),
                  accent: p.indigo,
                  onTap: onQuickWizard,
                ),
                if (onImportPolicy != null)
                  _QuickRailButton(
                    icon: Icons.file_upload_outlined,
                    label: tr(context, 'Import policy'),
                    onTap: onImportPolicy!,
                  ),
                if (onPrimaryPublish != null)
                  _QuickRailButton(
                    icon: Icons.sync_rounded,
                    label: tr(context, primaryPublishLabel),
                    accent: p.ok,
                    onTap: onPrimaryPublish!,
                  ),
              ],
            ),
          ),
        ),
      ],
    );
  }
}

class _LeftNavTile extends StatelessWidget {
  const _LeftNavTile({
    required this.icon,
    required this.label,
    required this.selected,
    required this.onTap,
  });

  final IconData icon;
  final String label;
  final bool selected;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    return Material(
      color: selected ? p.okSoft : Colors.transparent,
      borderRadius: BorderRadius.circular(10),
      child: InkWell(
        onTap: onTap,
        borderRadius: BorderRadius.circular(10),
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 9),
          child: Row(
            spacing: 9,
            children: [
              Icon(icon, size: 17, color: selected ? p.teal : p.muted),
              Expanded(
                child: Text(
                  label,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: Theme.of(context).textTheme.bodySmall?.copyWith(
                    color: selected ? p.teal : p.ink,
                    fontWeight: selected ? FontWeight.w700 : FontWeight.w500,
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _QuickRailButton extends StatelessWidget {
  const _QuickRailButton({
    required this.icon,
    required this.label,
    required this.onTap,
    this.accent,
  });

  final IconData icon;
  final String label;
  final VoidCallback onTap;
  final Color? accent;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    return Material(
      color: p.cardSubtle,
      shape: StadiumBorder(side: BorderSide(color: p.border)),
      child: InkWell(
        onTap: onTap,
        customBorder: const StadiumBorder(),
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
          child: Row(
            spacing: 8,
            children: [
              Icon(icon, size: 16, color: accent ?? p.muted),
              Expanded(
                child: Text(
                  label,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: Theme.of(context).textTheme.labelMedium
                      ?.copyWith(color: p.ink, fontWeight: FontWeight.w600),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _RightTelemetryRail extends StatelessWidget {
  const _RightTelemetryRail({
    required this.rules,
    required this.totalHits,
    required this.dropHits,
    required this.version,
  });

  final List<Json> rules;
  final int? totalHits;
  final int? dropHits;
  final int version;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final protoStats = _computeRealRuleProtoBreakdown(context, rules, p);
    final allowRules = rules
        .where((r) => r['action'] != 'deny' && r['action'] != 'drop')
        .length;
    final denyRules = rules.length - allowRules;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: 12,
      children: [
        // 1. Real RuleProtocol Distribution Donut Card (computed from actual ACL rules)
        Card(
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 12,
              children: [
                Text(
                  tr(context, 'Rule protocol breakdown'),
                  style: Theme.of(context).textTheme.titleSmall,
                ),
                Row(
                  spacing: 12,
                  children: [
                    CockpitDonutChart(
                      size: 96,
                      centerValue: '${rules.length}',
                      centerLabel: tr(context, 'rules'),
                      segments: [
                        for (final s in protoStats)
                          (value: s.count.toDouble(), color: s.color),
                      ],
                    ),
                    Expanded(
                      child: Column(
                        spacing: 6,
                        children: [
                          for (final s in protoStats)
                            Row(
                              mainAxisAlignment: MainAxisAlignment.spaceBetween,
                              children: [
                                _DotLegend(color: s.color, label: s.label),
                                Text(
                                  '${s.count}',
                                  style: const TextStyle(
                                    fontSize: 12,
                                    fontWeight: FontWeight.w700,
                                    fontFeatures: [
                                      FontFeature.tabularFigures(),
                                    ],
                                  ),
                                ),
                              ],
                            ),
                        ],
                      ),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),

        // 2. Real Action & Gateway Counters Card
        Card(
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 10,
              children: [
                Text(
                  tr(context, 'Policy summary'),
                  style: Theme.of(context).textTheme.titleSmall,
                ),
                _PolicyMiniEvent(
                  color: p.ok,
                  icon: Icons.check_circle_outline_rounded,
                  title:
                      '${tr(context, 'Allow')}: $allowRules ${tr(context, 'rules')}',
                  subtitle:
                      '${tr(context, 'Gateway & ACL')}: ${totalHits ?? '—'}',
                ),
                _PolicyMiniEvent(
                  color: denyRules > 0 ? p.danger : p.muted,
                  icon: Icons.block_rounded,
                  title:
                      '${tr(context, 'Deny')}: $denyRules ${tr(context, 'rules')}',
                  subtitle: '${tr(context, 'Drop')}: ${dropHits ?? '—'}',
                ),
                _PolicyMiniEvent(
                  color: p.teal,
                  icon: Icons.verified_rounded,
                  title:
                      '${tr(context, 'Policy version')} v${version > 0 ? version : 1}',
                  subtitle: tr(context, 'Synced across mesh peers'),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }

  List<({String label, int count, Color color})> _computeRealRuleProtoBreakdown(
    BuildContext context,
    List<Json> rules,
    CockpitPalette p,
  ) {
    var wildcard = 0;
    var tcp = 0;
    var udp = 0;
    var icmp = 0;
    for (final r in rules) {
      final proto = '${r['proto'] ?? '*'}'.toLowerCase();
      if (proto == 'tcp') {
        tcp++;
      } else if (proto == 'udp') {
        udp++;
      } else if (proto.startsWith('icmp')) {
        icmp++;
      } else {
        wildcard++;
      }
    }
    return [
      (label: '* (All)', count: wildcard, color: p.teal),
      (label: 'TCP', count: tcp, color: p.indigo),
      (label: 'UDP', count: udp, color: p.ok),
      (label: 'ICMP', count: icmp, color: p.warn),
    ];
  }
}

class _DotLegend extends StatelessWidget {
  const _DotLegend({required this.color, required this.label});
  final Color color;
  final String label;

  @override
  Widget build(BuildContext context) => Row(
    mainAxisSize: MainAxisSize.min,
    spacing: 5,
    children: [
      Container(
        width: 7,
        height: 7,
        decoration: BoxDecoration(color: color, shape: BoxShape.circle),
      ),
      Text(label, style: Theme.of(context).textTheme.bodySmall),
    ],
  );
}

class _PolicyMiniEvent extends StatelessWidget {
  const _PolicyMiniEvent({
    required this.color,
    required this.icon,
    required this.title,
    required this.subtitle,
  });

  final Color color;
  final IconData icon;
  final String title;
  final String subtitle;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      spacing: 8,
      children: [
        Container(
          width: 22,
          height: 22,
          decoration: BoxDecoration(
            color: color.withValues(alpha: .14),
            shape: BoxShape.circle,
          ),
          child: Icon(icon, size: 13, color: color),
        ),
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            spacing: 1,
            children: [
              Text(
                title,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: Theme.of(context).textTheme.labelMedium
                    ?.copyWith(color: p.ink),
              ),
              Text(
                subtitle,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: Theme.of(context).textTheme.bodySmall
                    ?.copyWith(fontSize: 11, color: p.muted),
              ),
            ],
          ),
        ),
      ],
    );
  }
}
