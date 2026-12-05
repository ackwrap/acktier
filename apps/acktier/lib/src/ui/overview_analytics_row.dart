import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import 'cockpit_charts.dart';
import 'cockpit_widgets.dart';
import 'theme.dart';

class OverviewAnalyticsRow extends StatelessWidget {
  const OverviewAnalyticsRow({
    super.key,
    required this.rxSeries,
    required this.txSeries,
    required this.selectedPeer,
    required this.events,
    this.onOpenLogs,
  });

  final List<double> rxSeries;
  final List<double> txSeries;
  final Json? selectedPeer;
  final List<({String badge, String message, String time, PillTone tone})>
  events;
  final VoidCallback? onOpenLogs;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final latestDl = rxSeries.lastOrNull;
    final latestUl = txSeries.lastOrNull;

    final peer = selectedPeer;
    final peerOnline = peer?['online'] == true;
    final baseRtt = peerOnline ? (peer?['rttMillis'] as num?) : null;
    final peerName = '${peer?['name'] ?? peer?['hostname'] ?? '—'}';
    final lossRate = peerOnline ? (peer?['lossRate'] as num?) : null;

    return CockpitResponsiveGrid(
      minItemWidth: 320,
      maxColumns: 3,
      spacing: 12,
      children: [
        // 1. Local Live Traffic Card
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 12,
              children: [
                Row(
                  spacing: 8,
                  children: [
                    _MiniIconBox(icon: Icons.bar_chart_rounded, color: p.ok),
                    Expanded(
                      child: Text(
                        tr(context, 'Local live traffic'),
                        style: Theme.of(context).textTheme.titleSmall,
                      ),
                    ),
                  ],
                ),
                Row(
                  spacing: 18,
                  children: [
                    _TrafficStat(
                      label: '↓ ${tr(context, 'Download')}',
                      value: latestDl == null
                          ? '—'
                          : '${latestDl.toStringAsFixed(2)} Mbps',
                      color: p.ok,
                    ),
                    _TrafficStat(
                      label: '↑ ${tr(context, 'Upload')}',
                      value: latestUl == null
                          ? '—'
                          : '${(latestUl * 1000).round()} Kbps',
                      color: p.indigo,
                    ),
                  ],
                ),
                if (rxSeries.length >= 2 && txSeries.length >= 2)
                  CockpitDualAreaChart(
                    primary: rxSeries,
                    secondary: txSeries,
                    primaryColor: p.ok,
                    secondaryColor: p.indigo,
                    height: 118,
                  )
                else
                  Text(tr(context, 'Waiting for traffic samples')),
              ],
            ),
          ),
        ),

        // 2. Link Quality Card
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 12,
              children: [
                Row(
                  spacing: 8,
                  children: [
                    _MiniIconBox(
                      icon: Icons.wifi_tethering_rounded,
                      color: p.teal,
                    ),
                    Expanded(
                      child: Text(
                        peer != null
                            ? '${tr(context, 'Link quality')} ($peerName)'
                            : tr(context, 'Link quality'),
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: Theme.of(context).textTheme.titleSmall,
                      ),
                    ),
                  ],
                ),
                Row(
                  spacing: 8,
                  children: [
                    Expanded(
                      child: _QualityChip(
                        label: tr(context, 'Latency'),
                        value: baseRtt != null && baseRtt > 0
                            ? '${baseRtt.toStringAsFixed(1)} ms'
                            : '—',
                      ),
                    ),
                    Expanded(
                      child: _QualityChip(
                        label: tr(context, 'Link protocol'),
                        value: peerOnline
                            ? '${peer?['activePath'] ?? '—'}'
                            : '—',
                      ),
                    ),
                    Expanded(
                      child: _QualityChip(
                        label: tr(context, 'Packet loss'),
                        value: lossRate != null
                            ? '${(lossRate * 100).toStringAsFixed(2)}%'
                            : '—',
                        valueColor: lossRate == null
                            ? null
                            : (lossRate < .01 ? p.ok : p.warn),
                      ),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),

        // 3. Recent Events Card
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 10,
              children: [
                Wrap(
                  alignment: WrapAlignment.spaceBetween,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  spacing: 8,
                  runSpacing: 6,
                  children: [
                    Row(
                      mainAxisSize: MainAxisSize.min,
                      spacing: 8,
                      children: [
                        _MiniIconBox(
                          icon: Icons.schedule_rounded,
                          color: p.indigo,
                        ),
                        Flexible(
                          child: Text(
                            tr(context, 'Recent events'),
                            style: Theme.of(context).textTheme.titleSmall,
                          ),
                        ),
                      ],
                    ),
                    if (onOpenLogs != null)
                      TextButton(
                        onPressed: onOpenLogs,
                        style: compactCockpitButtonStyle(context),
                        child: Text(tr(context, 'View all')),
                      ),
                  ],
                ),
                if (events.isEmpty)
                  Padding(
                    padding: const EdgeInsets.symmetric(vertical: 28),
                    child: Center(
                      child: Text(
                        tr(context, 'No recent activity'),
                        style: Theme.of(context).textTheme.bodySmall
                            ?.copyWith(color: p.muted),
                      ),
                    ),
                  )
                else
                  for (final ev in events.take(4))
                    _EventItem(
                      badge: ev.badge,
                      message: ev.message,
                      time: ev.time,
                      tone: ev.tone,
                    ),
              ],
            ),
          ),
        ),
      ],
    );
  }
}

class _MiniIconBox extends StatelessWidget {
  const _MiniIconBox({required this.icon, required this.color});
  final IconData icon;
  final Color color;

  @override
  Widget build(BuildContext context) => Container(
    width: 26,
    height: 26,
    decoration: BoxDecoration(
      color: color.withValues(alpha: .12),
      borderRadius: BorderRadius.circular(7),
    ),
    child: Icon(icon, size: 15, color: color),
  );
}

class _TrafficStat extends StatelessWidget {
  const _TrafficStat({
    required this.label,
    required this.value,
    required this.color,
  });

  final String label;
  final String value;
  final Color color;

  @override
  Widget build(BuildContext context) => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    spacing: 2,
    children: [
      Text(
        label,
        style: Theme.of(context).textTheme.bodySmall?.copyWith(
          color: color,
          fontSize: 11.5,
          fontWeight: FontWeight.w600,
        ),
      ),
      Text(
        value,
        style: Theme.of(context).textTheme.titleSmall?.copyWith(
          fontWeight: FontWeight.w800,
          fontFeatures: const [FontFeature.tabularFigures()],
        ),
      ),
    ],
  );
}

class _QualityChip extends StatelessWidget {
  const _QualityChip({
    required this.label,
    required this.value,
    this.valueColor,
  });

  final String label;
  final String value;
  final Color? valueColor;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 6),
      decoration: BoxDecoration(
        color: p.cardSubtle,
        borderRadius: BorderRadius.circular(9),
        border: Border.all(color: p.border),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        spacing: 2,
        children: [
          Text(
            label,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: Theme.of(context).textTheme.bodySmall
                ?.copyWith(fontSize: 11, color: p.muted),
          ),
          Text(
            value,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: Theme.of(context).textTheme.labelLarge?.copyWith(
              fontSize: 12.5,
              fontWeight: FontWeight.w700,
              color: valueColor ?? p.ink,
              fontFeatures: const [FontFeature.tabularFigures()],
            ),
          ),
        ],
      ),
    );
  }
}

class _EventItem extends StatelessWidget {
  const _EventItem({
    required this.badge,
    required this.message,
    required this.time,
    required this.tone,
  });

  final String badge;
  final String message;
  final String time;
  final PillTone tone;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final (color, icon) = switch (tone) {
      PillTone.ok => (p.ok, Icons.check_circle_rounded),
      PillTone.warn => (p.warn, Icons.warning_amber_rounded),
      PillTone.danger => (p.danger, Icons.cancel_rounded),
      PillTone.info => (p.indigo, Icons.swap_horiz_rounded),
      PillTone.neutral => (p.teal, Icons.info_rounded),
    };
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 3),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        spacing: 9,
        children: [
          Padding(
            padding: const EdgeInsets.only(top: 2),
            child: Icon(icon, size: 16, color: color),
          ),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              spacing: 1,
              children: [
                Text(
                  badge,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: Theme.of(context).textTheme.labelMedium
                      ?.copyWith(color: p.ink, fontWeight: FontWeight.w700),
                ),
                Text(
                  message,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: Theme.of(context).textTheme.bodySmall
                      ?.copyWith(fontSize: 11.5, color: p.muted),
                ),
              ],
            ),
          ),
          Text(
            time,
            style: Theme.of(context).textTheme.bodySmall?.copyWith(
              fontSize: 11,
              color: p.muted,
              fontFeatures: const [FontFeature.tabularFigures()],
            ),
          ),
        ],
      ),
    );
  }
}
