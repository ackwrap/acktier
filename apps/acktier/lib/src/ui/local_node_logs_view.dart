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

    final summary = CockpitResponsiveGrid(
      minItemWidth: 190,
      maxColumns: 4,
      children: [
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
      ],
    );

    return AppPage.fill(
      workbench: true,
      body: LayoutBuilder(
        builder: (context, constraints) => Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          spacing: 14,
          children: [
            ConstrainedBox(
              constraints: BoxConstraints(maxHeight: constraints.maxHeight / 3),
              child: SingleChildScrollView(primary: false, child: summary),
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

  Widget _buildLogPanel(
    BuildContext context,
    List<LogEntryRecord> filtered, {
    required bool narrow,
  }) {
    final p = CockpitPalette.of(context);
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(18),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          spacing: 12,
          children: [
            CockpitToolbar(
              leading: CockpitSegmentedBar<String>(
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
                  color: const Color(0xFF0E171F),
                  borderRadius: BorderRadius.circular(12),
                  border: Border.all(color: p.borderStrong),
                ),
                child: filtered.isEmpty
                    ? Center(
                        child: Text(
                          tr(context, 'No entries'),
                          style: const TextStyle(color: Color(0xFF8CA2B5)),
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
    final levelColor = switch (entry.level) {
      'ERR' => const Color(0xFFF87171),
      'WARN' => const Color(0xFFFBBF24),
      _ => const Color(0xFF34D399),
    };
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      spacing: narrow ? 6 : 10,
      children: [
        Text(
          narrow ? _shortTime(entry.time) : entry.time,
          style: TextStyle(
            fontFamily: 'monospace',
            fontSize: narrow ? 11 : 12,
            color: const Color(0xFF6E8599),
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
          style: const TextStyle(
            fontFamily: 'monospace',
            fontSize: 12,
            color: Color(0xFF60A5FA),
            fontWeight: FontWeight.w600,
          ),
        ),
        Expanded(
          child: SelectableText(
            entry.message,
            style: const TextStyle(
              fontFamily: 'monospace',
              fontSize: 12,
              color: Color(0xFFE2ECF5),
            ),
          ),
        ),
      ],
    );
  }
}
