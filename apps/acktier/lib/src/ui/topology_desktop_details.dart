part of 'topology_preview.dart';

String? _linkProtocol(Json? link) => switch (link?['proto']) {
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

String _linkSummary(Json? link) =>
    [?_linkProtocol(link), ?_linkLatency(link)].join(' · ');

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
        Text(
          tr(context, label),
          style: theme.textTheme.bodySmall?.copyWith(
            color: theme.colorScheme.onSurfaceVariant,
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
    return Tooltip(
      message: center.origin.toString(),
      child: Material(
        color: colors.surface,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(10),
          side: BorderSide(color: connected ? color : colors.outlineVariant),
        ),
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 10),
          child: Row(
            spacing: 8,
            children: [
              Icon(Icons.dns_outlined, size: 17, color: color),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  mainAxisAlignment: MainAxisAlignment.center,
                  spacing: 2,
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
                      style: theme.textTheme.bodySmall?.copyWith(
                        color: colors.onSurfaceVariant,
                      ),
                    ),
                    Text(
                      '${tr(context, state)}${latency == null ? '' : ' · ${latency.toStringAsFixed(1)} ms'}',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: theme.textTheme.bodySmall?.copyWith(
                        color: connected ? color : colors.onSurfaceVariant,
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _StageLabel extends StatelessWidget {
  const _StageLabel(this.label, {this.suffix = ''});

  final String label;
  final String suffix;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Text(
      '${tr(context, label)}$suffix',
      style: theme.textTheme.bodySmall?.copyWith(
        color: theme.colorScheme.onSurfaceVariant,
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
            TextField(
              autofocus: true,
              decoration: InputDecoration(
                prefixIcon: const Icon(Icons.search),
                labelText: tr(context, 'Search by name or address'),
              ),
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
    required this.node,
    required this.nodes,
    required this.links,
    required this.focusKey,
    required this.stretch,
  });

  final Json? node;
  final Map<Object?, Json> nodes;
  final List<Json> links;
  final Object? focusKey;
  final bool stretch;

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
    final body = Padding(
      padding: const EdgeInsets.fromLTRB(20, 18, 20, 12),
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
                    label: 'Packet loss',
                    value: _linkLoss(report),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 16),
            KeyValueRow(
              label: 'Virtual address',
              value: ip.isEmpty ? '—' : ip,
              selectable: ip.isNotEmpty,
              compact: true,
            ),
            if (peer != null)
              KeyValueRow(
                label: 'Link peer',
                value: _nodeLabel(peer),
                compact: true,
              ),
            KeyValueRow(
              label: 'Link protocol',
              value: _linkProtocol(report) ?? '—',
              compact: true,
            ),
            KeyValueRow(
              label: 'Reported links',
              value: '${related.length}',
              compact: true,
            ),
            if (node['canRelay'] == true)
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
          padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 16),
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
        if (stretch)
          Expanded(child: SingleChildScrollView(child: body))
        else
          body,
        if (node != null)
          Padding(
            padding: const EdgeInsets.fromLTRB(20, 8, 20, 18),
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
                  onPressed: ip.isEmpty
                      ? null
                      : () async {
                          await Clipboard.setData(ClipboardData(text: ip));
                          if (context.mounted) showNotice(context, 'Copied');
                        },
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
            final summary = _linkSummary(link);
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
