import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import 'cockpit_widgets.dart';
import 'theme.dart';

class OverviewAnalyticsRow extends StatelessWidget {
  const OverviewAnalyticsRow({
    super.key,
    required this.showRecentEvents,
    required this.events,
    this.exitPanelBuilder,
    this.onOpenLogs,
  }) : assert(showRecentEvents || exitPanelBuilder != null);

  final bool showRecentEvents;
  final List<({String badge, String message, String time, PillTone tone})>
  events;
  final Widget Function(bool sideBySide)? exitPanelBuilder;
  final VoidCallback? onOpenLogs;

  Widget _eventsCard(BuildContext context) {
    final p = CockpitPalette.of(context);
    final hasExitPanel = exitPanelBuilder != null;

    return Card(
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
  }

  @override
  Widget build(BuildContext context) {
    return LayoutBuilder(
      builder: (context, bounds) {
        final exitPanel = exitPanelBuilder?.call(bounds.maxWidth >= 880);
        if (!showRecentEvents) return exitPanel!;
        final eventsCard = _eventsCard(context);
        if (exitPanel == null) return eventsCard;
        if (bounds.maxWidth >= 880) {
          return IntrinsicHeight(
            child: Row(
              spacing: 12,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Expanded(flex: 56, child: exitPanel),
                Expanded(flex: 44, child: eventsCard),
              ],
            ),
          );
        }
        return CockpitResponsiveGrid(
          minItemWidth: 320,
          maxColumns: 2,
          spacing: 12,
          children: [exitPanel, eventsCard],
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
