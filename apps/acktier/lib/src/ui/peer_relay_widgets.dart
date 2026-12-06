part of 'peer_relay_control.dart';

class _StepBadge extends StatelessWidget {
  const _StepBadge({required this.number});

  final String number;

  @override
  Widget build(BuildContext context) {
    final palette = CockpitPalette.of(context);
    return Container(
      width: 18,
      height: 18,
      alignment: Alignment.center,
      decoration: BoxDecoration(
        shape: BoxShape.circle,
        color: palette.accentWash,
        border: Border.all(color: palette.accentBorder),
      ),
      child: Text(
        number,
        style: Theme.of(context).textTheme.labelSmall?.copyWith(
          fontSize: 10.5,
          fontWeight: FontWeight.w700,
          color: palette.teal,
        ),
      ),
    );
  }
}

class _RelayOptionCard extends StatelessWidget {
  const _RelayOptionCard({
    required this.title,
    required this.subtitle,
    required this.selected,
    required this.enabled,
    required this.onTap,
    this.badge = '',
    this.rttText,
    this.rttColor,
    this.warn = false,
  });

  final String title;
  final String subtitle;
  final String badge;
  final String? rttText;
  final Color? rttColor;
  final bool selected;
  final bool warn;
  final bool enabled;
  final VoidCallback? onTap;

  @override
  Widget build(BuildContext context) {
    final palette = CockpitPalette.of(context);
    final text = Theme.of(context).textTheme;
    final borderColor = selected
        ? (warn ? palette.warn : palette.teal)
        : (warn ? palette.warn.withValues(alpha: .42) : palette.border);
    final fill = selected
        ? (warn ? palette.warnSoft : palette.accentWash)
        : palette.card;
    return Material(
      color: fill,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(10),
        side: BorderSide(color: borderColor),
      ),
      child: InkWell(
        borderRadius: BorderRadius.circular(10),
        onTap: enabled ? onTap : null,
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 11, vertical: 9),
          child: Row(
            spacing: 10,
            children: [
              Container(
                width: 14,
                height: 14,
                decoration: BoxDecoration(
                  shape: BoxShape.circle,
                  border: Border.all(
                    color: selected
                        ? (warn ? palette.warn : palette.teal)
                        : palette.muted,
                    width: 2,
                  ),
                ),
                alignment: Alignment.center,
                child: selected
                    ? Container(
                        width: 6,
                        height: 6,
                        decoration: BoxDecoration(
                          shape: BoxShape.circle,
                          color: warn ? palette.warn : palette.teal,
                        ),
                      )
                    : null,
              ),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  spacing: 2,
                  children: [
                    Text(
                      title,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: text.bodySmall?.copyWith(
                        fontWeight: FontWeight.w600,
                        color: enabled || selected
                            ? palette.ink
                            : palette.disabledText,
                      ),
                    ),
                    if (subtitle.isNotEmpty)
                      Text(
                        subtitle,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: text.labelSmall?.copyWith(color: palette.muted),
                      ),
                  ],
                ),
              ),
              if (badge.isNotEmpty)
                Container(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 6,
                    vertical: 2,
                  ),
                  decoration: BoxDecoration(
                    color: palette.cardSubtle,
                    borderRadius: BorderRadius.circular(6),
                    border: Border.all(color: palette.border),
                  ),
                  child: Text(
                    badge,
                    style: text.labelSmall?.copyWith(
                      color: palette.muted,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                ),
              if (rttText != null)
                Text(
                  rttText!,
                  style: text.labelSmall?.copyWith(
                    color: rttColor ?? palette.muted,
                    fontWeight: FontWeight.w700,
                  ),
                ),
            ],
          ),
        ),
      ),
    );
  }
}

class _ProtocolPill extends StatelessWidget {
  const _ProtocolPill({
    required this.label,
    required this.selected,
    required this.enabled,
    required this.onTap,
    this.tooltip,
  });

  final String label;
  final bool selected;
  final bool enabled;
  final VoidCallback? onTap;
  final String? tooltip;

  @override
  Widget build(BuildContext context) {
    final palette = CockpitPalette.of(context);
    final text = Theme.of(context).textTheme;
    final button = Material(
      color: selected ? palette.accentWash : palette.card,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(8),
        side: BorderSide(color: selected ? palette.teal : palette.border),
      ),
      child: InkWell(
        borderRadius: BorderRadius.circular(8),
        onTap: enabled ? onTap : null,
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 11, vertical: 6),
          child: Text(
            label,
            style: text.labelMedium?.copyWith(
              fontWeight: selected ? FontWeight.w700 : FontWeight.w500,
              color: selected
                  ? palette.teal
                  : (enabled ? palette.ink : palette.disabledText),
            ),
          ),
        ),
      ),
    );
    if (tooltip == null) return button;
    return Tooltip(message: tooltip!, child: button);
  }
}

class _PerHopProtocolCard extends StatelessWidget {
  const _PerHopProtocolCard({
    super.key,
    required this.hopIndex,
    required this.fromLabel,
    required this.toLabel,
    required this.selectedProtocol,
    required this.saving,
    required this.isLocalFirstHop,
    required this.listenerEnabled,
    required this.onSelectProtocol,
    this.onRemoveHop,
  });

  final int hopIndex;
  final String fromLabel;
  final String toLabel;
  final String selectedProtocol;
  final bool saving;
  final bool isLocalFirstHop;
  final bool Function(String proto) listenerEnabled;
  final ValueChanged<String> onSelectProtocol;
  final VoidCallback? onRemoveHop;

  @override
  Widget build(BuildContext context) {
    final palette = CockpitPalette.of(context);
    final text = Theme.of(context).textTheme;
    final hopBadge = tr(context, 'Hop {0}').replaceFirst('{0}', '${hopIndex + 1}');
    return Container(
      padding: const EdgeInsets.all(10),
      decoration: BoxDecoration(
        color: palette.cardSubtle,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: palette.border),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        spacing: 8,
        children: [
          Row(
            spacing: 8,
            children: [
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 1),
                decoration: BoxDecoration(
                  color: palette.accentWash,
                  borderRadius: BorderRadius.circular(999),
                  border: Border.all(color: palette.accentBorder),
                ),
                child: Text(
                  hopBadge,
                  style: text.labelSmall?.copyWith(
                    fontWeight: FontWeight.w700,
                    color: palette.teal,
                  ),
                ),
              ),
              Expanded(
                child: Text(
                  '$fromLabel → $toLabel',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: text.bodySmall?.copyWith(
                    fontWeight: FontWeight.w600,
                    color: palette.ink,
                  ),
                ),
              ),
              if (onRemoveHop != null)
                TextButton(
                  style: TextButton.styleFrom(
                    visualDensity: VisualDensity.compact,
                    padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
                    foregroundColor: palette.muted,
                  ),
                  onPressed: saving ? null : onRemoveHop,
                  child: Text(
                    tr(context, 'Remove hop'),
                    style: text.labelSmall?.copyWith(color: palette.muted),
                  ),
                ),
            ],
          ),
          Wrap(
            spacing: 6,
            runSpacing: 6,
            children: [
              _ProtocolPill(
                label: tr(context, 'Automatic'),
                selected: selectedProtocol == 'auto',
                enabled: !saving,
                onTap: () => onSelectProtocol('auto'),
              ),
              for (final entry in peerTransportNames.entries)
                _ProtocolPill(
                  label: entry.value,
                  selected: selectedProtocol == entry.key,
                  enabled: !saving && (!isLocalFirstHop || listenerEnabled(entry.key)),
                  tooltip: !isLocalFirstHop || listenerEnabled(entry.key)
                      ? null
                      : tr(context, '{0} unavailable').replaceFirst('{0}', entry.value),
                  onTap: () => onSelectProtocol(entry.key),
                ),
            ],
          ),
        ],
      ),
    );
  }
}

class _PeerPathDiagram extends StatelessWidget {
  const _PeerPathDiagram({
    required this.path,
    required this.emptyLabel,
    required this.firstHopEditable,
    this.configuredHopKeys = const [],
    this.maxHeight = 260,
  });

  final List<Json> path;
  final String emptyLabel;
  final bool firstHopEditable;
  final List<String> configuredHopKeys;
  final double maxHeight;

  @override
  Widget build(BuildContext context) {
    final palette = CockpitPalette.of(context);
    final text = Theme.of(context).textTheme;

    Widget rolePill(String label, {bool accent = false}) => Container(
      padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 1),
      decoration: BoxDecoration(
        color: accent ? palette.accentWash : palette.cardSubtle,
        borderRadius: BorderRadius.circular(999),
        border: Border.all(
          color: accent ? palette.accentBorder : palette.border,
        ),
      ),
      child: Text(
        label,
        style: text.labelSmall?.copyWith(
          fontSize: 10.5,
          fontWeight: FontWeight.w600,
          color: accent ? palette.teal : palette.muted,
        ),
      ),
    );

    Widget node(
      Object? name, {
      bool solid = false,
      bool muted = false,
      String? role,
      bool accentRole = false,
    }) => Row(
      spacing: 10,
      children: [
        Container(
          width: 10,
          height: 10,
          decoration: BoxDecoration(
            shape: BoxShape.circle,
            color: solid ? palette.teal : palette.card,
            border: Border.all(
              color: muted ? palette.muted : palette.teal,
              width: 2,
            ),
            boxShadow: solid
                ? [
                    BoxShadow(
                      color: palette.teal.withValues(alpha: .24),
                      spreadRadius: 3,
                    ),
                  ]
                : null,
          ),
        ),
        Expanded(
          child: Text(
            tr(context, '$name'),
            style: text.bodySmall?.copyWith(
              fontWeight: solid ? FontWeight.w700 : FontWeight.w600,
              color: palette.ink,
            ),
          ),
        ),
        if (role != null) rolePill(role, accent: accentRole),
      ],
    );

    Widget hopConnector(
      String protocol, {
      required bool controlled,
      required String? hint,
    }) => Row(
      spacing: 12,
      children: [
        SizedBox(
          width: 10,
          height: 28,
          child: Center(
            child: controlled
                ? Container(
                    width: 2,
                    height: 28,
                    color: palette.teal.withValues(alpha: .72),
                  )
                : Column(
                    mainAxisAlignment: MainAxisAlignment.spaceEvenly,
                    children: [
                      for (var i = 0; i < 4; i++)
                        Container(
                          width: 2,
                          height: 4,
                          color: palette.muted.withValues(alpha: .55),
                        ),
                    ],
                  ),
          ),
        ),
        Container(
          padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 1),
          decoration: BoxDecoration(
            color: controlled ? palette.accentWash : palette.cardSubtle,
            borderRadius: BorderRadius.circular(999),
            border: Border.all(
              color: controlled ? palette.accentBorder : palette.border,
            ),
          ),
          child: Text(
            protocol,
            style: text.labelSmall?.copyWith(
              fontWeight: FontWeight.w600,
              color: controlled ? palette.teal : palette.muted,
            ),
          ),
        ),
        if (hint != null)
          Text(
            hint,
            style: text.labelSmall?.copyWith(color: palette.muted),
          ),
      ],
    );

    return DecoratedBox(
      decoration: BoxDecoration(
        color: Color.alphaBlend(
          palette.teal.withValues(alpha: .04),
          palette.card,
        ),
        border: Border.all(color: palette.border),
        borderRadius: BorderRadius.circular(12),
      ),
      child: ConstrainedBox(
        constraints: BoxConstraints(maxHeight: maxHeight),
        child: SingleChildScrollView(
          key: const ValueKey('peer-path-diagram'),
          primary: false,
          padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 13),
          child: path.isEmpty
              ? Padding(
                  padding: const EdgeInsets.symmetric(horizontal: 8),
                  child: Text(
                    tr(context, emptyLabel),
                    style: text.bodyMedium?.copyWith(
                      color: emptyLabel == 'Selected relay unavailable'
                          ? palette.warn
                          : palette.muted,
                    ),
                  ),
                )
              : Column(
                  children: [
                    Padding(
                      padding: const EdgeInsets.symmetric(horizontal: 8),
                      child: node(
                        path.first['from'],
                        solid: true,
                        role: tr(context, 'Origin'),
                      ),
                    ),
                    for (final (index, hop) in path.indexed)
                      Builder(
                        builder: (context) {
                          final isPinnedChain = configuredHopKeys.isNotEmpty;
                          final configuredProto =
                              '${hop['configuredProtocol'] ?? ''}'.trim();
                          final hopToKey = '${hop['toKey'] ?? ''}'.trim();
                          final controlled = isPinnedChain
                              ? (configuredProto.isNotEmpty ||
                                    (index < configuredHopKeys.length &&
                                        (hopToKey.isEmpty ||
                                            hopToKey ==
                                                configuredHopKeys[index])))
                              : index == 0;
                          final hint = isPinnedChain
                              ? tr(
                                  context,
                                  controlled ? 'Source-routed' : 'Auto hop',
                                )
                              : (index == 0
                                    ? (firstHopEditable
                                          ? tr(context, 'Editable hop')
                                          : null)
                                    : tr(context, 'Auto hop'));
                          String? role;
                          if (hop['to'] != 'Center relay') {
                            if (index == 0 && path.length == 1) {
                              role = tr(context, 'Direct');
                            } else if (index == 0 && path.length > 1) {
                              role = tr(context, 'First hop');
                            } else if (index > 0 && index < path.length - 1) {
                              role = tr(
                                context,
                                'Hop {0} relay',
                              ).replaceFirst('{0}', '${index + 1}');
                            }
                          }
                          final rawProto = '${hop['protocol'] ?? ''}'.trim();
                          final protoText = rawProto.isEmpty || rawProto == 'auto'
                              ? '—'
                              : (peerTransportNames[rawProto] ?? rawProto);
                          return Container(
                            margin: controlled
                                ? const EdgeInsets.symmetric(vertical: 3)
                                : EdgeInsets.zero,
                            padding: controlled
                                ? const EdgeInsets.symmetric(
                                    horizontal: 8,
                                    vertical: 5,
                                  )
                                : const EdgeInsets.symmetric(horizontal: 8),
                            decoration: controlled
                                ? BoxDecoration(
                                    color: palette.teal.withValues(alpha: .07),
                                    borderRadius: BorderRadius.circular(10),
                                  )
                                : null,
                            child: Column(
                              children: [
                                hopConnector(
                                  protoText,
                                  controlled: controlled,
                                  hint: hint,
                                ),
                                node(
                                  hop['to'],
                                  solid: index == path.length - 1,
                                  muted: !controlled && index < path.length - 1,
                                  role: role,
                                  accentRole: controlled && path.length > 1,
                                ),
                              ],
                            ),
                          );
                        },
                      ),
                  ],
                ),
        ),
      ),
    );
  }
}
