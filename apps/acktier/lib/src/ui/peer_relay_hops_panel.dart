part of 'peer_relay_control.dart';

class _RelayHopSlotsPanel extends StatelessWidget {
  const _RelayHopSlotsPanel({
    super.key,
    required this.targetKey,
    required this.relayHops,
    required this.candidates,
    required this.saving,
    required this.onSelectAuto,
    required this.onSelectHopSlot,
    required this.candidateLabel,
  });

  final String targetKey;
  final List<Json> relayHops;
  final List<Json> candidates;
  final bool saving;
  final VoidCallback onSelectAuto;
  final void Function(int slotIndex, String hopKey) onSelectHopSlot;
  final String Function(Json candidate) candidateLabel;

  @override
  Widget build(BuildContext context) {
    final palette = CockpitPalette.of(context);
    final text = Theme.of(context).textTheme;
    final transit = relayHops.length >= 2
        ? relayHops.sublist(0, relayHops.length - 1)
        : const <Json>[];

    String slotValue(int idx) =>
        idx < transit.length ? '${transit[idx]['peer'] ?? ''}' : '';

    List<Json> optionsForSlot(int idx) {
      final used = <String>{
        targetKey,
        for (var i = 0; i < transit.length; i++)
          if (i != idx) '${transit[i]['peer'] ?? ''}',
      };
      final cur = slotValue(idx);
      return [
        for (final c in candidates)
          if (c['nodePublicKey'] is String &&
              !used.contains(c['nodePublicKey']) &&
              ((c['online'] == true && c['canRelay'] == true) ||
                  c['nodePublicKey'] == cur))
            c,
      ];
    }

    Widget buildSlot(int idx) {
      final cur = slotValue(idx);
      final opts = optionsForSlot(idx);
      final isFirst = idx == 0;
      final enabled = !saving && (isFirst || idx <= transit.length);
      final hasCurInOpts =
          cur.isNotEmpty && opts.any((c) => c['nodePublicKey'] == cur);
      final stepLabel = tr(
        context,
        'Hop {0} relay',
      ).replaceFirst('{0}', '${idx + 1}');
      final noneLabel = !isFirst && idx > transit.length
          ? tr(context, 'Select Hop {0} first').replaceFirst('{0}', '$idx')
          : tr(context, 'Direct to destination');
      return Container(
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
        decoration: BoxDecoration(
          color: cur.isNotEmpty ? palette.accentWash : palette.card,
          borderRadius: BorderRadius.circular(10),
          border: Border.all(
            color: cur.isNotEmpty ? palette.accentBorder : palette.border,
          ),
        ),
        child: Row(
          spacing: 10,
          children: [
            Container(
              padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 2),
              decoration: BoxDecoration(
                color: cur.isNotEmpty ? palette.accentWash : palette.cardSubtle,
                borderRadius: BorderRadius.circular(999),
                border: Border.all(
                  color: cur.isNotEmpty ? palette.accentBorder : palette.border,
                ),
              ),
              child: Text(
                stepLabel,
                style: text.labelSmall?.copyWith(
                  fontWeight: FontWeight.w700,
                  color: cur.isNotEmpty ? palette.teal : palette.muted,
                ),
              ),
            ),
            Expanded(
              child: CockpitSelectField<String>(
                key: ValueKey('peer-hop-slot-$idx'),
                value: cur,
                items: [
                  if (!isFirst)
                    DropdownMenuItem(
                      value: '',
                      child: Text(
                        noneLabel,
                        overflow: TextOverflow.ellipsis,
                        style: text.bodySmall?.copyWith(color: palette.muted),
                      ),
                    ),
                  if (cur.isNotEmpty && !hasCurInOpts)
                    DropdownMenuItem(
                      value: cur,
                      child: Text(
                        '${tr(context, 'Selected relay unavailable')} (${cur.length > 12 ? cur.substring(0, 12) : cur})',
                        overflow: TextOverflow.ellipsis,
                        style: text.bodySmall?.copyWith(color: palette.warn),
                      ),
                    ),
                  for (final c in opts)
                    DropdownMenuItem(
                      value: '${c['nodePublicKey']}',
                      child: Text(
                        candidateLabel(c),
                        overflow: TextOverflow.ellipsis,
                        style: text.bodySmall,
                      ),
                    ),
                ],
                onChanged: enabled
                    ? (val) {
                        if (val != null && val != cur) {
                          onSelectHopSlot(idx, val);
                        }
                      }
                    : null,
              ),
            ),
          ],
        ),
      );
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: 7,
      children: [
        _RelayOptionCard(
          title: tr(context, 'Automatic'),
          subtitle: tr(context, 'Direct first, auto-relay when needed'),
          selected: false,
          enabled: !saving,
          onTap: onSelectAuto,
        ),
        buildSlot(0),
        buildSlot(1),
        buildSlot(2),
      ],
    );
  }
}
