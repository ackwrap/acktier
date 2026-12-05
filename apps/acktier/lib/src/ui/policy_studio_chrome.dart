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
    this.dense = false,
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
  final bool dense;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final total = totalHits;
    final drops = dropHits;
    final hasCounters = total != null && drops != null;
    final allowHits = hasCounters && !dense ? math.max(0, total - drops) : null;
    final blockRate = hasCounters && total > 0 ? (drops / total) * 100 : 0.0;
    final allowRatio = ruleCount > 0 ? allowCount / ruleCount : 0.0;

    return CockpitResponsiveGrid(
      minItemWidth: dense ? 188 : 205,
      maxColumns: 5,
      spacing: dense ? 10 : 12,
      equalHeight: dense,
      children: [
        CockpitKpiCard(
          dense: dense,
          icon: Icons.verified_user_outlined,
          label: tr(context, 'Policy status'),
          value: statusLabel,
          tone: statusTone,
          subtitle: statusSubtitle,
        ),
        CockpitKpiCard(
          dense: dense,
          icon: Icons.inventory_2_outlined,
          label: tr(context, 'ACL rules'),
          value: '$ruleCount',
          tone: PillTone.ok,
          subtitle:
              '${tr(context, 'Allow')} $allowCount · ${tr(context, 'Deny')} $denyCount',
          trailingVisual: dense
              ? null
              : CockpitRingGauge(
                  progress: allowRatio,
                  label: '$ruleCount',
                  color: p.teal,
                  size: 42,
                ),
        ),
        CockpitKpiCard(
          dense: dense,
          icon: Icons.groups_outlined,
          label: tr(context, 'Groups & hosts'),
          value: '$groupCount / $hostCount',
          tone: PillTone.info,
          subtitle:
              '${tr(context, 'Members')} $memberCount · ${tr(context, 'hosts')} $hostCount',
        ),
        CockpitKpiCard(
          dense: dense,
          icon: Icons.swap_horiz_rounded,
          label: tr(context, 'Gateway & ACL'),
          value: total == null ? '—' : _fmtNum(total),
          tone: PillTone.ok,
          subtitle: switch ((allowHits, drops)) {
            (final allow?, final drop?) =>
              '${tr(context, 'Allow')} ${_fmtNum(allow)} · ${tr(context, 'Drop')} ${_fmtNum(drop)}',
            (null, final drop?) => '${tr(context, 'Drop')} ${_fmtNum(drop)}',
            _ => null,
          },
        ),
        CockpitKpiCard(
          dense: dense,
          icon: Icons.shield_outlined,
          label: tr(context, 'Block rate'),
          value: hasCounters && !dense
              ? '${blockRate.toStringAsFixed(2)}%'
              : '—',
          tone: dense
              ? PillTone.neutral
              : (blockRate > 5 ? PillTone.warn : PillTone.ok),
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

class PolicyStudioFrame extends StatelessWidget {
  const PolicyStudioFrame({
    super.key,
    required this.centerStage,
    required this.rules,
    required this.totalHits,
    required this.dropHits,
  });

  final Widget centerStage;
  final List<Json> rules;
  final int? totalHits;
  final int? dropHits;

  @override
  Widget build(BuildContext context) => LayoutBuilder(
    builder: (context, constraints) {
      if (constraints.maxWidth < 1220) return centerStage;

      return Padding(
        padding: const EdgeInsets.fromLTRB(18, 8, 18, 12),
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: desktopContentWidth),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              spacing: 14,
              children: [
                Expanded(child: centerStage),
                SizedBox(
                  width: 282,
                  child: SingleChildScrollView(
                    child: _RightTelemetryRail(
                      rules: rules,
                      totalHits: totalHits,
                      dropHits: dropHits,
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

class _RightTelemetryRail extends StatelessWidget {
  const _RightTelemetryRail({
    required this.rules,
    required this.totalHits,
    required this.dropHits,
  });

  final List<Json> rules;
  final int? totalHits;
  final int? dropHits;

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
