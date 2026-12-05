import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import 'cockpit_widgets.dart';
import 'theme.dart';

class OverviewAnalyticsRow extends StatelessWidget {
  const OverviewAnalyticsRow({
    super.key,
    required this.selectedPeer,
    required this.events,
    this.exitPanelBuilder,
    this.onOpenLogs,
  });

  final Json? selectedPeer;
  final List<({String badge, String message, String time, PillTone tone})>
  events;
  final Widget Function(bool sideBySide)? exitPanelBuilder;
  final VoidCallback? onOpenLogs;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final peer = selectedPeer;
    final peerOnline = peer?['online'] == true;
    final baseRtt = peerOnline ? (peer?['rttMillis'] as num?) : null;
    final peerName = '${peer?['name'] ?? peer?['hostname'] ?? '—'}';
    final lossRate = peerOnline ? (peer?['lossRate'] as num?) : null;
    final hasExitPanel = exitPanelBuilder != null;

    final qualityCard = Card(
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          spacing: 10,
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
                    value: peerOnline ? '${peer?['activePath'] ?? '—'}' : '—',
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
    );

    final eventsCard = Card(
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
                    style: Theme.of(
                      context,
                    ).textTheme.bodySmall?.copyWith(color: p.muted),
                  ),
                ),
              )
            else
              for (final ev in events.take(hasExitPanel ? 6 : 4))
                _EventItem(
                  badge: ev.badge,
                  message: ev.message,
                  time: ev.time,
                  tone: ev.tone,
                ),
          ],
        ),
      ),
    );

    return LayoutBuilder(
      builder: (context, bounds) {
        final exitPanel = exitPanelBuilder?.call(bounds.maxWidth >= 880);
        if (bounds.maxWidth >= 880) {
          final left = exitPanel == null
              ? qualityCard
              : Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  spacing: 12,
                  children: [
                    qualityCard,
                    Expanded(child: exitPanel),
                  ],
                );
          return IntrinsicHeight(
            child: Row(
              spacing: 12,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Expanded(flex: hasExitPanel ? 56 : 50, child: left),
                Expanded(flex: hasExitPanel ? 44 : 50, child: eventsCard),
              ],
            ),
          );
        }
        return CockpitResponsiveGrid(
          minItemWidth: 320,
          maxColumns: 2,
          spacing: 12,
          children: [qualityCard, ?exitPanel, eventsCard],
        );
      },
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
            style: Theme.of(
              context,
            ).textTheme.bodySmall?.copyWith(fontSize: 11, color: p.muted),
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
    final text = Theme.of(context).textTheme.bodySmall;
    return Tooltip(
      message: '$badge\n$message',
      child: Padding(
        padding: const EdgeInsets.symmetric(vertical: 3),
        child: Row(
          spacing: 8,
          children: [
            Icon(icon, size: 15, color: color),
            Expanded(
              child: Text.rich(
                TextSpan(
                  children: [
                    TextSpan(
                      text: '$badge  ',
                      style: TextStyle(
                        color: p.ink,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                    TextSpan(text: message),
                  ],
                ),
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: text?.copyWith(color: p.muted),
              ),
            ),
            Text(
              time,
              style: text?.copyWith(
                fontSize: 11,
                color: p.muted,
                fontFeatures: const [FontFeature.tabularFigures()],
              ),
            ),
          ],
        ),
      ),
    );
  }
}
