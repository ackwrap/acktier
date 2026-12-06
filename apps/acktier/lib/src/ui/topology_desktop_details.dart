part of 'topology_preview.dart';

String? _linkProtocol(BuildContext context, Json? link) =>
    switch (link?['proto']) {
      'peer-relay' => tr(context, 'Multi-hop'),
      'relay' => tr(context, 'Relay'),
      final String proto when proto.isNotEmpty => proto.toUpperCase(),
      _ => null,
    };

String? _linkLatency(Json? link) => switch (link?['rttMs']) {
  final num rtt when rtt > 0 => '${rtt.toStringAsFixed(1)} ms',
  _ => null,
};

String? _linkLoss(Json? link) => switch (link?['loss']) {
  final num loss => '${(loss * 100).toStringAsFixed(1)}%',
  _ => null,
};

String _linkSummary(BuildContext context, Json? link) =>
    [?_linkProtocol(context, link), ?_linkLatency(link)].join(' · ');

class _TopologyLineLegend extends StatelessWidget {
  const _TopologyLineLegend({
    required this.label,
    required this.color,
    this.dotted = false,
    this.dashed = false,
  });

  final String label;
  final Color color;
  final bool dotted;
  final bool dashed;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Row(
      mainAxisSize: MainAxisSize.min,
      spacing: 6,
      children: [
        SizedBox(
          width: 24,
          child: Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              for (var i = 0; i < (dotted ? 5 : (dashed ? 3 : 1)); i++)
                Container(
                  width: dotted ? 2 : (dashed ? 5 : 24),
                  height: 2,
                  decoration: BoxDecoration(
                    color: color,
                    borderRadius: BorderRadius.circular(2),
                  ),
                ),
            ],
          ),
        ),
        Flexible(
          child: Text(
            tr(context, label),
            style: theme.textTheme.bodySmall?.copyWith(
              color: theme.colorScheme.onSurfaceVariant,
            ),
          ),
        ),
      ],
    );
  }
}

class _TopologyCenterTile extends StatelessWidget {
  const _TopologyCenterTile({required this.center, required this.color});

  final TopologyCenter center;
  final Color color;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colors = theme.colorScheme;
    final connected = center.relayConnected == true;
    final state = centerRelayStatusLabel(center);
    final latency = connected ? center.relayRttMs : null;
    final stateText =
        '${tr(context, state)}${latency == null ? '' : ' · ${latency.toStringAsFixed(1)} ms'}';
    final tint = connected
        ? Color.alphaBlend(color.withValues(alpha: .06), colors.surface)
        : colors.surface;
    return Tooltip(
      message: center.origin.toString(),
      child: Material(
        color: tint,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(14),
          side: BorderSide(
            color: connected
                ? color.withValues(alpha: .48)
                : colors.outlineVariant,
          ),
        ),
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 12),
          child: Row(
            spacing: 10,
            children: [
              DecoratedBox(
                decoration: BoxDecoration(
                  color: color.withValues(alpha: .12),
                  borderRadius: BorderRadius.circular(8),
                ),
                child: Padding(
                  padding: const EdgeInsets.all(6),
                  child: Icon(Icons.dns_outlined, size: 15, color: color),
                ),
              ),
              Expanded(
                flex: 5,
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  mainAxisAlignment: MainAxisAlignment.center,
                  spacing: 1,
                  children: [
                    Text(
                      tr(context, 'Center'),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: theme.textTheme.bodySmall?.copyWith(
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                    Text(
                      center.origin.authority,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: theme.textTheme.labelSmall?.copyWith(
                        color: colors.onSurfaceVariant,
                        fontFamily: 'monospace',
                      ),
                    ),
                  ],
                ),
              ),
              Flexible(
                flex: 3,
                child: DecoratedBox(
                  decoration: BoxDecoration(
                    color: connected
                        ? color.withValues(alpha: .11)
                        : colors.surfaceContainer,
                    borderRadius: BorderRadius.circular(999),
                  ),
                  child: Padding(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 8,
                      vertical: 3,
                    ),
                    child: Text(
                      stateText,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: theme.textTheme.labelSmall?.copyWith(
                        color: connected ? color : colors.onSurfaceVariant,
                        fontWeight: FontWeight.w600,
                        fontFeatures: const [FontFeature.tabularFigures()],
                      ),
                    ),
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

class _TopologyNodeTile extends StatelessWidget {
  const _TopologyNodeTile({
    required this.node,
    required this.selected,
    required this.local,
    required this.report,
    this.center,
    required this.showSummary,
    required this.onTap,
  });

  final Json node;
  final bool selected;
  final bool local;
  final Json? report;
  final TopologyCenter? center;
  final bool showSummary;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colors = theme.colorScheme;
    final online = node['online'] == true;
    final address = node['ip'] is String ? node['ip'] as String : '';
    final summary = _linkSummary(context, report);
    final merged = _isCenterMember(node);
    final centerAddress = '${node['centerAddress'] ?? ''}';
    final highlighted = selected || local;
    final statusText = merged
        ? (report != null
              ? summary
              : _centerConnectionText(context, center, showLatency: !local))
        : !online
        ? tr(context, 'Offline')
        : (!local && showSummary && summary.isNotEmpty ? summary : '');
    return Material(
      color: highlighted ? colors.surface : colors.surfaceContainerLow,
      elevation: selected ? 1.5 : 0,
      shadowColor: colors.shadow.withValues(alpha: .14),
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(12),
        side: BorderSide(
          color: highlighted ? colors.primary : colors.outlineVariant,
          width: selected ? 1.6 : (local ? 1.3 : 1.0),
        ),
      ),
      clipBehavior: Clip.antiAlias,
      child: Stack(
        alignment: AlignmentDirectional.centerStart,
        children: [
          if (local)
            PositionedDirectional(
              top: 12,
              bottom: 12,
              start: 0,
              width: 3.5,
              child: ColoredBox(color: colors.primary),
            ),
          ListTile(
            dense: true,
            visualDensity: const VisualDensity(vertical: -3),
            selected: selected,
            selectedColor: colors.onSurface,
            minVerticalPadding: 0,
            minTileHeight: 0,
            minLeadingWidth: 8,
            horizontalTitleGap: 8,
            contentPadding: const EdgeInsets.symmetric(horizontal: 12),
            leading: Icon(
              Icons.circle,
              size: 9,
              color: online ? colors.primary : colors.outline,
            ),
            title: Row(
              spacing: 6,
              children: [
                Expanded(
                  flex: 2,
                  child: Text(
                    _nodeLabel(node),
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: theme.textTheme.bodySmall?.copyWith(
                      fontWeight: FontWeight.w700,
                      color: highlighted
                          ? colors.onSurface
                          : colors.onSurfaceVariant,
                    ),
                  ),
                ),
                if (local || merged)
                  Flexible(
                    child: DecoratedBox(
                      decoration: BoxDecoration(
                        color: colors.primary.withValues(alpha: .12),
                        borderRadius: BorderRadius.circular(999),
                      ),
                      child: Padding(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 6,
                          vertical: 1,
                        ),
                        child: Text(
                          tr(context, merged ? 'Center' : 'This device'),
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: theme.textTheme.labelSmall?.copyWith(
                            fontSize: 10,
                            fontWeight: FontWeight.w700,
                            color: colors.primary,
                          ),
                        ),
                      ),
                    ),
                  ),
              ],
            ),
            subtitle:
                address.isNotEmpty ||
                    statusText.isNotEmpty ||
                    centerAddress.isNotEmpty
                ? Column(
                    mainAxisSize: MainAxisSize.min,
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        spacing: 8,
                        children: [
                          if (address.isNotEmpty)
                            Expanded(
                              child: Text(
                                address,
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: theme.textTheme.labelSmall?.copyWith(
                                  fontFamily: 'monospace',
                                  color: colors.onSurfaceVariant,
                                ),
                              ),
                            ),
                          if (statusText.isNotEmpty)
                            Flexible(
                              child: Text(
                                statusText,
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: theme.textTheme.labelSmall?.copyWith(
                                  color: online
                                      ? colors.primary
                                      : colors.outline,
                                  fontWeight: FontWeight.w600,
                                  fontFeatures: const [
                                    FontFeature.tabularFigures(),
                                  ],
                                ),
                              ),
                            ),
                        ],
                      ),
                      if (centerAddress.isNotEmpty)
                        Text(
                          centerAddress,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: theme.textTheme.labelSmall?.copyWith(
                            color: colors.onSurfaceVariant,
                          ),
                        ),
                    ],
                  )
                : null,
            onTap: onTap,
          ),
        ],
      ),
    );
  }
}

class _TopologyLinkPill extends StatelessWidget {
  const _TopologyLinkPill({
    required this.label,
    required this.color,
    required this.selected,
    required this.onTap,
  });

  final String label;
  final Color color;
  final bool selected;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colors = theme.colorScheme;
    return Material(
      color: colors.surface,
      elevation: selected ? 2 : 0.5,
      shadowColor: colors.shadow.withValues(alpha: .16),
      shape: StadiumBorder(
        side: BorderSide(
          color: color.withValues(alpha: selected ? .9 : .45),
          width: selected ? 1.3 : 1.0,
        ),
      ),
      clipBehavior: Clip.antiAlias,
      child: InkWell(
        onTap: onTap,
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 3),
          child: Text(
            label,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: theme.textTheme.labelSmall?.copyWith(
              fontSize: 11,
              fontWeight: FontWeight.w700,
              color: color,
              fontFeatures: const [FontFeature.tabularFigures()],
            ),
          ),
        ),
      ),
    );
  }
}

class _TopologyMoreTile extends StatelessWidget {
  const _TopologyMoreTile({required this.count, required this.onTap});

  final int count;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colors = theme.colorScheme;
    return Material(
      color: colors.surface,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(12),
        side: BorderSide(color: colors.outlineVariant),
      ),
      clipBehavior: Clip.antiAlias,
      child: InkWell(
        onTap: onTap,
        child: Center(
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 10),
            child: Text(
              '+$count ${tr(context, 'more nodes')} · ${tr(context, 'All nodes')}',
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: theme.textTheme.labelSmall?.copyWith(
                color: colors.primary,
                fontWeight: FontWeight.w700,
                fontFeatures: const [FontFeature.tabularFigures()],
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _TopologyZoomControls extends StatelessWidget {
  const _TopologyZoomControls({
    required this.scale,
    required this.onZoomOut,
    required this.onReset,
    required this.onZoomIn,
  });

  final double scale;
  final VoidCallback onZoomOut;
  final VoidCallback onReset;
  final VoidCallback onZoomIn;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colors = theme.colorScheme;
    final buttonStyle = IconButton.styleFrom(
      minimumSize: const Size(26, 26),
      maximumSize: const Size(26, 26),
      padding: EdgeInsets.zero,
      tapTargetSize: MaterialTapTargetSize.shrinkWrap,
    );
    return Material(
      color: colors.surface.withValues(alpha: .92),
      elevation: 2,
      shadowColor: colors.shadow.withValues(alpha: .16),
      shape: StadiumBorder(side: BorderSide(color: colors.outlineVariant)),
      clipBehavior: Clip.antiAlias,
      child: Padding(
        padding: const EdgeInsets.all(2),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            IconButton(
              tooltip: tr(context, 'Zoom out'),
              style: buttonStyle,
              icon: const Icon(Icons.remove_rounded, size: 15),
              onPressed: onZoomOut,
            ),
            Tooltip(
              message: tr(context, 'Reset zoom'),
              child: InkWell(
                onTap: onReset,
                borderRadius: BorderRadius.circular(999),
                child: Padding(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 8,
                    vertical: 4,
                  ),
                  child: Text(
                    '${(scale * 100).round()}%',
                    style: theme.textTheme.labelSmall?.copyWith(
                      fontWeight: FontWeight.w700,
                      fontFeatures: const [FontFeature.tabularFigures()],
                    ),
                  ),
                ),
              ),
            ),
            IconButton(
              tooltip: tr(context, 'Zoom in'),
              style: buttonStyle,
              icon: const Icon(Icons.add_rounded, size: 15),
              onPressed: onZoomIn,
            ),
          ],
        ),
      ),
    );
  }
}

class _TopologyPicker extends StatefulWidget {
  const _TopologyPicker({required this.nodes, required this.selectedKey});

  final List<Json> nodes;
  final Object? selectedKey;

  @override
  State<_TopologyPicker> createState() => _TopologyPickerState();
}

class _TopologyPickerState extends State<_TopologyPicker> {
  String _query = '';

  @override
  Widget build(BuildContext context) {
    final matching = widget.nodes.where((node) {
      final ip = '${node['ip'] ?? ''}';
      return _nodeLabel(node).toLowerCase().contains(_query) ||
          ip.contains(_query);
    }).toList();
    return AlertDialog(
      title: Text('${tr(context, 'All nodes')} (${widget.nodes.length})'),
      content: SizedBox(
        width: 450,
        height: math.min(360.0, MediaQuery.sizeOf(context).height * .50),
        child: Column(
          spacing: 12,
          children: [
            CockpitField(
              autofocus: true,
              prefixIcon: const Icon(Icons.search_rounded, size: 18),
              hint: tr(context, 'Search by name or address'),
              onChanged: (value) =>
                  setState(() => _query = value.trim().toLowerCase()),
            ),
            Expanded(
              child: matching.isEmpty
                  ? Center(child: Text(tr(context, 'No matching nodes')))
                  : ListView.separated(
                      itemCount: matching.length,
                      separatorBuilder: (_, _) => const Divider(height: 1),
                      itemBuilder: (context, index) {
                        final node = matching[index];
                        return ListTile(
                          contentPadding: EdgeInsets.zero,
                          selected: node['key'] == widget.selectedKey,
                          title: Text(_nodeLabel(node)),
                          subtitle: Text('${node['ip'] ?? ''}'),
                          onTap: () => Navigator.of(context).pop(node),
                        );
                      },
                    ),
            ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: Text(tr(context, 'Close')),
        ),
      ],
    );
  }
}

class _TopologyDetails extends StatelessWidget {
  const _TopologyDetails({
    super.key,
    required this.node,
    required this.nodes,
    required this.links,
    required this.focusKey,
    this.actions,
  });

  final Json? node;
  final Map<Object?, Json> nodes;
  final List<Json> links;
  final Object? focusKey;
  final Widget? actions;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colors = theme.colorScheme;
    final node = this.node;
    final key = node?['key'];
    final related = node == null
        ? <Json>[]
        : links.where((link) => link['a'] == key || link['b'] == key).toList();
    Object? otherKey(Json link) => link['a'] == key ? link['b'] : link['a'];
    final online = node?['online'] == true;
    final report = online
        ? related.where((link) => otherKey(link) == focusKey).firstOrNull ??
              related.firstOrNull
        : null;
    final peer = report == null ? null : nodes[otherKey(report)];
    final ip = node?['ip'] as String? ?? '';
    Future<void> copyAddress() async {
      await Clipboard.setData(ClipboardData(text: ip));
      if (context.mounted) showNotice(context, 'Copied');
    }

    final activePath = node?['activePath'];
    final localPeer = node?['localPeer'] as Json?;
    final body = Padding(
      padding: const EdgeInsets.fromLTRB(18, 14, 18, 8),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          if (node == null)
            Text(
              tr(context, 'No entries'),
              style: TextStyle(color: colors.onSurfaceVariant),
            )
          else ...[
            Wrap(
              spacing: 8,
              runSpacing: 6,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                Text(
                  _nodeLabel(node),
                  style: theme.textTheme.titleLarge?.copyWith(
                    fontWeight: FontWeight.w800,
                  ),
                ),
                DecoratedBox(
                  decoration: ShapeDecoration(
                    color: online
                        ? colors.primaryContainer
                        : colors.surfaceContainer,
                    shape: const StadiumBorder(),
                  ),
                  child: Padding(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 8,
                      vertical: 2,
                    ),
                    child: Text(
                      tr(context, online ? 'Online' : 'Offline'),
                      style: theme.textTheme.bodySmall?.copyWith(
                        color: online
                            ? colors.onPrimaryContainer
                            : colors.onSurfaceVariant,
                      ),
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 14),
            Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              spacing: 10,
              children: [
                Expanded(
                  child: _DetailMetric(
                    label: 'Latency',
                    value: _linkLatency(report),
                  ),
                ),
                Expanded(
                  child: _DetailMetric(
                    label: 'Probe loss',
                    value: _linkLoss(report),
                  ),
                ),
                if (localPeer != null)
                  Expanded(
                    child: _DetailMetric(
                      label: 'Route cost',
                      value: switch (localPeer['effectiveCostMs']) {
                        final num cost when cost.isFinite && cost > 0 =>
                          '${cost.toStringAsFixed(1)} ms',
                        _ => null,
                      },
                    ),
                  ),
              ],
            ),
            const SizedBox(height: 12),
            KeyValueRow(
              label: 'Virtual address',
              value: ip.isEmpty ? '—' : ip,
              selectable: ip.isNotEmpty,
              compact: true,
            ),
            KeyValueRow(
              label: 'Link protocol',
              value:
                  activePath is String && activePath.startsWith('unavailable-')
                  ? unavailablePeerTransport(context, activePath)
                  : _linkProtocol(context, report) ?? '—',
              compact: true,
            ),
            if (localPeer != null) ...[
              KeyValueRow(
                label: 'Current route',
                value: switch (localPeer['meshHops']) {
                  final String hops when hops.isNotEmpty => hops.replaceAll(
                    RegExp(r'\s*->\s*'),
                    ' → ',
                  ),
                  _ when online && peer != null =>
                    '${_nodeLabel(peer)} → ${_nodeLabel(node)}',
                  _ => '—',
                },
                compact: true,
              ),
              KeyValueRow(
                label: 'Receive / send traffic',
                value: [
                  for (final field in ['rxBytes', 'txBytes'])
                    if (localPeer[field] case final int bytes)
                      formatBytesCompact(bytes)
                    else
                      '—',
                ].join(' / '),
                compact: true,
              ),
            ] else if (peer != null)
              KeyValueRow(
                label: 'Link peer',
                value: _nodeLabel(peer),
                compact: true,
              ),
            for (final metric in pathTelemetry)
              if (metric.format(report?[metric.key]) case final value?)
                KeyValueRow(label: metric.label, value: value, compact: true),
            if (localPeer == null)
              KeyValueRow(
                label: 'Reported links',
                value: '${related.length}',
                compact: true,
              ),
            if (localPeer == null && node['canRelay'] == true)
              Text(
                tr(context, 'Relay-capable'),
                style: theme.textTheme.bodySmall,
              ),
          ],
        ],
      ),
    );
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Padding(
          padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 13),
          child: Semantics(
            header: true,
            child: Text(
              tr(context, 'Node details'),
              style: theme.textTheme.titleSmall?.copyWith(
                fontWeight: FontWeight.w700,
              ),
            ),
          ),
        ),
        const Divider(height: 1),
        body,
        if (actions case final workbenchActions?)
          Padding(
            padding: const EdgeInsets.fromLTRB(18, 6, 18, 16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              spacing: 6,
              children: [
                workbenchActions,
                if (ip.isNotEmpty)
                  TextButton.icon(
                    onPressed: copyAddress,
                    style: compactCockpitButtonStyle(context),
                    icon: const Icon(Icons.copy_rounded, size: 13),
                    label: Text(tr(context, 'Copy address')),
                  ),
              ],
            ),
          )
        else if (node != null)
          Padding(
            padding: const EdgeInsets.fromLTRB(18, 6, 18, 16),
            child: ButtonRow(
              children: [
                FilledButton.icon(
                  onPressed: related.isEmpty
                      ? null
                      : () => _showLinks(context, related, otherKey),
                  style: FilledButton.styleFrom(
                    textStyle: theme.textTheme.bodySmall?.copyWith(
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  icon: const Icon(Icons.timeline_rounded, size: 16),
                  label: Text(tr(context, 'View links')),
                ),
                OutlinedButton(
                  onPressed: ip.isEmpty ? null : copyAddress,
                  style: OutlinedButton.styleFrom(
                    textStyle: theme.textTheme.bodySmall?.copyWith(
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  child: Text(tr(context, 'Copy address')),
                ),
              ],
            ),
          ),
      ],
    );
  }

  Future<void> _showLinks(
    BuildContext context,
    List<Json> related,
    Object? Function(Json) otherKey,
  ) => showDialog<void>(
    context: context,
    builder: (context) => AlertDialog(
      title: Text(tr(context, 'Reported links')),
      content: SizedBox(
        width: 420,
        height: math.min(320.0, MediaQuery.sizeOf(context).height * .47),
        child: ListView.separated(
          itemCount: related.length,
          separatorBuilder: (_, _) => const Divider(height: 1),
          itemBuilder: (context, index) {
            final link = related[index];
            final peer = nodes[otherKey(link)];
            final summary = _linkSummary(context, link);
            final loss = _linkLoss(link);
            final details = [
              if (summary.isNotEmpty) summary,
              if (loss != null) '$loss ${tr(context, 'packet loss')}',
            ];
            return ListTile(
              contentPadding: EdgeInsets.zero,
              title: Text(peer == null ? '—' : _nodeLabel(peer)),
              subtitle: details.isEmpty ? null : Text(details.join(' · ')),
            );
          },
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: Text(tr(context, 'Close')),
        ),
      ],
    ),
  );
}

class _DetailMetric extends StatelessWidget {
  const _DetailMetric({required this.label, required this.value});

  final String label;
  final String? value;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colors = theme.colorScheme;
    return DecoratedBox(
      decoration: BoxDecoration(
        color: colors.surfaceContainerLow,
        border: Border.all(color: colors.outlineVariant),
        borderRadius: BorderRadius.circular(10),
      ),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 14),
        child: Column(
          spacing: 5,
          children: [
            Text(
              tr(context, label),
              textAlign: TextAlign.center,
              style: theme.textTheme.bodySmall?.copyWith(
                color: colors.onSurfaceVariant,
              ),
            ),
            Text(
              value ?? '—',
              style: theme.textTheme.titleLarge?.copyWith(
                color: value == null ? colors.outline : colors.onSurface,
                fontFeatures: const [FontFeature.tabularFigures()],
              ),
            ),
          ],
        ),
      ),
    );
  }
}
