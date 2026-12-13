import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import 'cockpit_controls.dart';
import 'cockpit_widgets.dart';
import 'local_node_telemetry.dart';
import 'shared.dart';
import 'theme.dart';

class LocalNodeLogsTab extends StatefulWidget {
  const LocalNodeLogsTab({
    super.key,
    required this.entries,
    required this.paused,
    required this.onTogglePause,
    required this.onClear,
  });

  final List<LogEntryRecord> entries;
  final bool paused;
  final VoidCallback onTogglePause;
  final VoidCallback onClear;

  @override
  State<LocalNodeLogsTab> createState() => _LocalNodeLogsTabState();
}

class _LocalNodeLogsTabState extends State<LocalNodeLogsTab> {
  String _level = 'all';
  String _query = '';

  @override
  Widget build(BuildContext context) {
    final q = _query.trim().toLowerCase();
    final filtered = widget.entries
        .where((e) {
          if (_level != 'all' && e.level.toLowerCase() != _level) return false;
          if (q.isEmpty) return true;
          return '${e.tag} ${e.message} ${e.level}'.toLowerCase().contains(q);
        })
        .toList(growable: false);

    final infoCount = widget.entries.where((e) => e.level == 'INFO').length;
    final warnCount = widget.entries.where((e) => e.level == 'WARN').length;
    final errCount = widget.entries.where((e) => e.level == 'ERR').length;

    final metrics = <CockpitKpiCard>[
      CockpitKpiCard(
        icon: Icons.article_outlined,
        label: tr(context, 'Total'),
        value: '${widget.entries.length}',
        tone: PillTone.info,
        subtitle: tr(context, 'Buffered telemetry events'),
      ),
      CockpitKpiCard(
        icon: Icons.check_circle_outline_rounded,
        label: 'INFO / MESH',
        value: '$infoCount',
        tone: PillTone.ok,
        subtitle: tr(context, 'Normal link & route events'),
      ),
      CockpitKpiCard(
        icon: Icons.warning_amber_rounded,
        label: 'WARN',
        value: '$warnCount',
        tone: warnCount > 0 ? PillTone.warn : PillTone.neutral,
        subtitle: tr(context, 'Relay fallback or roaming'),
      ),
      CockpitKpiCard(
        icon: Icons.error_outline_rounded,
        label: 'ERR / DROP',
        value: '$errCount',
        tone: errCount > 0 ? PillTone.danger : PillTone.neutral,
        subtitle: tr(context, 'ACL drops or transport errors'),
      ),
    ];

    return AppPage.fill(
      workbench: true,
      body: LayoutBuilder(
        builder: (context, constraints) => Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          spacing: constraints.maxWidth < 800 ? 8 : 14,
          children: [
            ConstrainedBox(
              constraints: BoxConstraints(maxHeight: constraints.maxHeight / 3),
              child: SingleChildScrollView(
                primary: false,
                child: constraints.maxWidth < 800
                    ? _compactSummary(context, metrics, constraints.maxWidth)
                    : CockpitResponsiveGrid(
                        minItemWidth: 190,
                        maxColumns: 4,
                        children: metrics,
                      ),
              ),
            ),
            Expanded(
              child: _buildLogPanel(
                context,
                filtered,
                narrow: constraints.maxWidth < 560,
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _compactSummary(
    BuildContext context,
    List<CockpitKpiCard> metrics,
    double width,
  ) {
    final p = CockpitPalette.of(context);
    final columns = width >= MediaQuery.textScalerOf(context).scale(276)
        ? 4
        : 2;
    const gap = 6.0;
    final labels = [metrics.first.label, 'INFO', 'WARN', 'ERR'];
    final colors = [p.indigo, p.ok, p.warn, p.danger];
    return Wrap(
      key: const ValueKey('compact-log-summary'),
      spacing: gap,
      runSpacing: gap,
      children: [
        for (final (index, metric) in metrics.indexed)
          SizedBox(
            width: (width - gap * (columns - 1)) / columns,
            height: 18 + MediaQuery.textScalerOf(context).scale(20),
            child: Tooltip(
              message: '${metric.label} · ${metric.subtitle}',
              child: CockpitCardSurface.card(
                context,
                child: Padding(
                  padding: const EdgeInsets.symmetric(
                    vertical: 9,
                    horizontal: 4,
                  ),
                  child: FittedBox(
                    fit: BoxFit.scaleDown,
                    child: Row(
                      mainAxisSize: MainAxisSize.min,
                      spacing: 5,
                      children: [
                        Text(
                          labels[index],
                          style: TextStyle(
                            color: colors[index],
                            fontSize: 11,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                        Text(
                          metric.value,
                          style: TextStyle(
                            color: p.ink,
                            fontSize: 14,
                            fontWeight: FontWeight.w700,
                          ),
                        ),
                      ],
                    ),
                  ),
                ),
              ),
            ),
          ),
      ],
    );
  }

  Widget _buildLogPanel(
    BuildContext context,
    List<LogEntryRecord> filtered, {
    required bool narrow,
  }) {
    final p = CockpitPalette.of(context);
    return CockpitCardSurface.card(
      context,
      child: Padding(
        padding: EdgeInsets.all(narrow ? 12 : 18),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          spacing: 12,
          children: [
            CockpitToolbar(
              leading: FittedBox(
                fit: BoxFit.scaleDown,
                alignment: Alignment.centerLeft,
                child: CockpitSegmentedBar<String>(
                  compact: true,
                  selected: _level,
                  options: [
                    (value: 'all', label: tr(context, 'All')),
                    (value: 'info', label: 'INFO'),
                    (value: 'warn', label: 'WARN'),
                    (value: 'err', label: 'ERR'),
                  ],
                  onSelected: (v) => setState(() => _level = v),
                ),
              ),
              trailing: [
                CockpitSearchField(
                  value: _query,
                  hint: 'Filter logs',
                  width: 210,
                  onChanged: (v) => setState(() => _query = v),
                ),
                OutlinedButton.icon(
                  onPressed: widget.onTogglePause,
                  style: compactCockpitButtonStyle(context),
                  icon: Icon(
                    widget.paused
                        ? Icons.play_arrow_rounded
                        : Icons.pause_rounded,
                    size: 15,
                  ),
                  label: Text(tr(context, widget.paused ? 'Resume' : 'Pause')),
                ),
                OutlinedButton.icon(
                  onPressed: filtered.isEmpty
                      ? null
                      : () async {
                          final text = filtered
                              .map(
                                (e) =>
                                    '${e.time} [${e.level}] ${e.tag}: ${e.message}',
                              )
                              .join('\n');
                          await Clipboard.setData(ClipboardData(text: text));
                          if (context.mounted) {
                            showNotice(context, 'Copied');
                          }
                        },
                  style: compactCockpitButtonStyle(context),
                  icon: const Icon(Icons.copy_rounded, size: 15),
                  label: Text(tr(context, 'Copy')),
                ),
                TextButton(
                  onPressed: widget.onClear,
                  style: compactCockpitButtonStyle(context),
                  child: Text(tr(context, 'Clear')),
                ),
              ],
            ),
            Expanded(
              child: Container(
                clipBehavior: Clip.antiAlias,
                decoration: BoxDecoration(
                  color: p.logBackground,
                  borderRadius: BorderRadius.circular(12),
                  border: Border.all(color: p.borderStrong),
                ),
                child: filtered.isEmpty
                    ? Center(
                        child: Text(
                          tr(context, 'No entries'),
                          style: TextStyle(color: p.logEmpty),
                        ),
                      )
                    : ListView.separated(
                        primary: false,
                        padding: const EdgeInsets.all(14),
                        itemCount: filtered.length,
                        itemBuilder: (context, index) =>
                            _LogLineRow(entry: filtered[index], narrow: narrow),
                        separatorBuilder: (context, index) =>
                            const SizedBox(height: 6),
                      ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _LogLineRow extends StatelessWidget {
  const _LogLineRow({required this.entry, required this.narrow});

  final LogEntryRecord entry;
  final bool narrow;

  static String _shortTime(String raw) {
    final tIndex = raw.indexOf('T');
    if (tIndex >= 0 && raw.length >= tIndex + 9) {
      return raw.substring(tIndex + 1, tIndex + 9);
    }
    if (raw.length > 12 && raw.contains(' ')) {
      final parts = raw.split(' ');
      if (parts.last.length >= 8) return parts.last.substring(0, 8);
    }
    return raw;
  }

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final levelColor = switch (entry.level) {
      'ERR' => p.logError,
      'WARN' => p.logWarning,
      _ => p.logInfo,
    };
    final metadata = <Widget>[
      Text(
        narrow ? _shortTime(entry.time) : entry.time,
        style: TextStyle(
          fontFamily: 'monospace',
          fontSize: narrow ? 11 : 12,
          color: p.logTimestamp,
        ),
      ),
      Container(
        padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 1),
        decoration: BoxDecoration(
          color: levelColor.withValues(alpha: .16),
          borderRadius: BorderRadius.circular(4),
        ),
        child: Text(
          entry.level,
          style: TextStyle(
            fontFamily: 'monospace',
            fontSize: 11,
            fontWeight: FontWeight.w700,
            color: levelColor,
          ),
        ),
      ),
      Text(
        '[${entry.tag}]',
        style: TextStyle(
          fontFamily: 'monospace',
          fontSize: 12,
          color: p.logTag,
          fontWeight: FontWeight.w600,
        ),
      ),
    ];
    final message = SelectableText(
      entry.message,
      style: TextStyle(
        fontFamily: 'monospace',
        fontSize: 12,
        color: p.logMessage,
      ),
    );
    if (narrow) {
      return Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        spacing: 3,
        children: [
          Wrap(
            spacing: 6,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: metadata,
          ),
          message,
        ],
      );
    }
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      spacing: 10,
      children: [
        ...metadata,
        Expanded(child: message),
      ],
    );
  }
}
