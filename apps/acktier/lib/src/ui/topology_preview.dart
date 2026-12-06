import 'dart:math' as math;

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import 'peer_transport_control.dart';
import '../services/center.dart';
import 'cockpit_controls.dart';
import 'cockpit_widgets.dart';
import 'shared.dart';
import 'theme.dart';

part 'topology_desktop_details.dart';
part 'topology_layout.dart';
part 'topology_center.dart';
part 'topology_mobile_graph.dart';

typedef TopologyCenter = ({
  Uri origin,
  String localNodeKey,
  bool? relayConnected,
  bool signalingOnly,
  double? relayRttMs,
});

String centerRelayStatusLabel(TopologyCenter center) =>
    switch (center.relayConnected) {
      true when center.signalingOnly => 'Signaling only',
      true => 'Relay connected',
      false => 'Relay disconnected',
      null when center.localNodeKey.isEmpty =>
        center.signalingOnly ? 'Signaling only' : 'Control plane',
      null => 'Relay status unknown',
    };

String? formatPathDelivery(Object? value) {
  if (value is! Map) return null;
  final sent = value['sentMbps'];
  final delivered = value['deliveredMbps'];
  if (sent is! num ||
      delivered is! num ||
      !sent.isFinite ||
      !delivered.isFinite ||
      sent <= 0 ||
      delivered < 0) {
    return null;
  }
  return '${sent.toStringAsFixed(2)} / ${delivered.toStringAsFixed(2)} Mbps';
}

String? formatPathLoad(Object? value) {
  if (value is! Map) return null;
  final mbps = value['mbps'];
  final loss = value['loss'];
  if (mbps is! num || loss is! num || !mbps.isFinite || !loss.isFinite) {
    return null;
  }
  return '${mbps.toStringAsFixed(2)} Mbps · ${(100 * loss).toStringAsFixed(1)}%';
}

const pathTelemetry = [
  (key: 'pathDelivery', label: 'Sent / delivered', format: formatPathDelivery),
  (
    key: 'reversePathDelivery',
    label: 'Peer sent / received',
    format: formatPathDelivery,
  ),
  (key: 'pathLoad', label: 'Outbound load probe', format: formatPathLoad),
  (key: 'reversePathLoad', label: 'Inbound load probe', format: formatPathLoad),
];

class TopologyPreview extends StatelessWidget {
  const TopologyPreview(
    this.topology, {
    super.key,
    this.desktopCenter,
    this.desktopMetadata = const [],
    this.desktopAction,
    this.localNodeKey,
    this.desktopAbove,
    this.desktopBelow,
    this.nodeActions,
  });

  final Json? topology;
  final TopologyCenter? desktopCenter;
  final List<Widget> desktopMetadata;
  final Widget? desktopAction;
  final Object? localNodeKey;
  final Widget Function(Json?)? desktopAbove;
  final Widget Function(Json?)? desktopBelow;
  final Widget Function(Json)? nodeActions;

  @override
  Widget build(BuildContext context) {
    if (topology == null) {
      return Padding(
        padding: const EdgeInsets.all(18),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          spacing: 10,
          children: [
            const SectionTitle('Network topology'),
            Text(tr(context, 'No topology data')),
          ],
        ),
      );
    }
    final text = Theme.of(context).textTheme;
    final nodes = _topologyNodes(topology, desktopCenter);
    final links = rows(topology?['links']);
    if (isDesktopConsole(context)) {
      return _DesktopTopology(
        nodes: nodes,
        links: links,
        center: desktopCenter,
        metadata: desktopMetadata,
        action: desktopAction,
        localNodeKey: localNodeKey,
        above: desktopAbove,
        below: desktopBelow,
        nodeActions: nodeActions,
      );
    }
    final visible = _mobileTopologyNodes(nodes);
    final keys = visible.map((node) => node['key']).toSet();
    final visibleLinks = links
        .where((link) => keys.contains(link['a']) && keys.contains(link['b']))
        .toList(growable: false);
    final labels = _mobileTopologyLabels(
      context,
      visible,
      visibleLinks,
      desktopCenter,
    );
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: 12,
      children: [
        Wrap(
          spacing: 14,
          runSpacing: 6,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            const SectionTitle('Network topology'),
            Text(
              '${tr(context, 'Devices')}: ${nodes.length} · ${tr(context, 'Links')}: ${links.length}',
              style: text.bodySmall?.copyWith(
                color: Theme.of(context).colorScheme.onSurfaceVariant,
              ),
            ),
          ],
        ),
        Semantics(
          label: visible
              .map((node) {
                final state = tr(
                  context,
                  node['online'] == true ? 'Online' : 'Offline',
                );
                return '${labels[node['key']]?.replaceAll('\n', ' · ')}: $state';
              })
              .join(', '),
          child: LayoutBuilder(
            builder: (context, size) {
              final scaler = MediaQuery.textScalerOf(context);
              final height = _mobileTopologyHeight(
                size.maxWidth,
                scaler,
                visible,
              );
              return RepaintBoundary(
                child: ClipRRect(
                  borderRadius: BorderRadius.circular(6),
                  child: ColoredBox(
                    color: _mapBackground,
                    child: CustomPaint(
                      painter: _TopologyGraph(
                        visible,
                        visibleLinks,
                        text.bodySmall,
                        scaler,
                        labels,
                        desktopCenter,
                      ),
                      child: SizedBox(
                        height: height,
                        child: visible.isEmpty
                            ? Center(
                                child: Padding(
                                  padding: const EdgeInsets.all(16),
                                  child: Text(
                                    tr(
                                      context,
                                      'No devices in the current topology',
                                    ),
                                    textAlign: TextAlign.center,
                                    style: text.bodyMedium?.copyWith(
                                      color: _mapText,
                                    ),
                                  ),
                                ),
                              )
                            : null,
                      ),
                    ),
                  ),
                ),
              );
            },
          ),
        ),
        if (visible.isNotEmpty)
          Wrap(
            spacing: 18,
            runSpacing: 6,
            children: [
              const _Legend(label: 'Online', icon: Icons.circle, online: true),
              const _Legend(label: 'Offline', icon: Icons.circle_outlined),
              if (visible.length < nodes.length)
                Text(
                  '${tr(context, 'Devices shown')}: ${visible.length} / ${nodes.length}',
                  style: text.bodySmall,
                ),
            ],
          ),
      ],
    );
  }
}

enum _NodeFilter { all, online, direct, mesh, relay, offline }

_NodeFilter _nodePath(Json node) {
  if (node['online'] != true) return _NodeFilter.offline;
  return switch (node['activePath']) {
    final String path when path.startsWith('direct') => _NodeFilter.direct,
    'peer-relay' => _NodeFilter.mesh,
    'relay' => _NodeFilter.relay,
    _ => _NodeFilter.online,
  };
}

class _DesktopTopology extends StatefulWidget {
  const _DesktopTopology({
    required this.nodes,
    required this.links,
    required this.center,
    required this.metadata,
    this.action,
    this.localNodeKey,
    this.above,
    this.below,
    this.nodeActions,
  });

  final List<Json> nodes;
  final List<Json> links;
  final TopologyCenter? center;
  final List<Widget> metadata;
  final Widget? action;
  final Object? localNodeKey;
  final Widget Function(Json?)? above;
  final Widget Function(Json?)? below;
  final Widget Function(Json)? nodeActions;

  @override
  State<_DesktopTopology> createState() => _DesktopTopologyState();
}

class _DesktopTopologyState extends State<_DesktopTopology> {
  static const _maxRightSlots = 4;
  final _search = TextEditingController();
  _NodeFilter _filter = _NodeFilter.all;
  Object? _selectedKey;

  @override
  void dispose() {
    _search.dispose();
    super.dispose();
  }

  List<Json> _orderedNodes() => [
    for (final node in widget.nodes)
      if (node['online'] == true) node,
    for (final node in widget.nodes)
      if (node['online'] != true) node,
  ];

  List<Json> _prioritizePeers(
    List<Json> peers,
    Object? selectedKey,
    int count,
  ) {
    if (peers.length <= count) return peers;
    final picked = <Json>[];
    final selected = peers.where((n) => n['key'] == selectedKey).firstOrNull;
    if (selected != null) picked.add(selected);
    final center = peers.where(_isCenterMember).firstOrNull;
    if (center != null && center != selected) picked.add(center);
    for (final peer in peers) {
      if (picked.length >= count) break;
      if (!picked.contains(peer)) picked.add(peer);
    }
    return picked;
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colors = theme.colorScheme;
    final center = widget.center;
    final p = CockpitPalette.of(context);
    final local = widget.localNodeKey;
    final centerColor = local == null ? p.indigo : p.teal;
    final allNodes = _orderedNodes();
    final localNode = local == null
        ? null
        : allNodes.where((node) => node['key'] == local).firstOrNull;
    final ordered = allNodes.where((node) => node != localNode).toList();
    final online = ordered.where((node) => node['online'] == true).length;
    final byStatus = switch (_filter) {
      _NodeFilter.all => ordered,
      _NodeFilter.online => ordered.sublist(0, online),
      _NodeFilter.offline => ordered.sublist(online),
      _ => ordered.where((node) => _nodePath(node) == _filter).toList(),
    };
    final q = _search.text.trim().toLowerCase();
    final filtered = q.isEmpty
        ? byStatus
        : byStatus
              .where(
                (node) =>
                    _nodeLabel(node).toLowerCase().contains(q) ||
                    '${node['ip'] ?? ''}'.toLowerCase().contains(q),
              )
              .toList(growable: false);
    final anchorKey = localNode?['key'] ?? _topologyAnchor(filtered, center);
    final anchorNode =
        localNode ?? filtered.where((n) => n['key'] == anchorKey).firstOrNull;
    final otherPeers = filtered
        .where((n) => n['key'] != anchorKey)
        .toList(growable: false);
    final hiddenCount = otherPeers.length > _maxRightSlots
        ? otherPeers.length - (_maxRightSlots - 1)
        : 0;
    final chosenPeers = hiddenCount > 0
        ? _prioritizePeers(otherPeers, _selectedKey, _maxRightSlots - 1)
        : otherPeers;
    final visible = <Json>[?anchorNode, ...chosenPeers];
    final selected =
        visible.where((node) => node['key'] == _selectedKey).firstOrNull ??
        filtered.where((node) => node['key'] == _selectedKey).firstOrNull ??
        (local == null
            ? visible.firstOrNull
            : filtered.firstOrNull ?? localNode);
    final selectedKey = selected?['key'];
    final selectedIndex = filtered.indexWhere(
      (node) => node['key'] == selectedKey,
    );
    final nodesByKey = {for (final node in widget.nodes) node['key']: node};
    final focusKey = local ?? _topologyAnchor(visible, center);
    void select(Json? node) {
      setState(() => _selectedKey = node?['key']);
    }

    void step(int offset) {
      select(filtered[selectedIndex + offset]);
    }

    Future<void> openPicker() async {
      final node = await showDialog<Json>(
        context: context,
        builder: (_) =>
            _TopologyPicker(nodes: ordered, selectedKey: selectedKey),
      );
      if (!mounted || node == null) return;
      _search.clear();
      setState(() => _filter = _NodeFilter.all);
      select(node);
    }

    final content = Padding(
      padding: const EdgeInsets.fromLTRB(20, 18, 20, 16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        spacing: 14,
        children: [
          Wrap(
            alignment: WrapAlignment.spaceBetween,
            crossAxisAlignment: WrapCrossAlignment.center,
            spacing: 12,
            runSpacing: 6,
            children: [
              const CockpitPanelHeader(
                icon: Icons.hub_outlined,
                title: 'Mesh topology',
                subtitle: 'Select a node to inspect its reported links.',
              ),
              Wrap(
                spacing: 12,
                runSpacing: 6,
                children: [
                  if (_centerControlTargets(
                    center,
                    visible,
                    widget.links,
                  ).isNotEmpty)
                    _TopologyLineLegend(
                      label: 'Center connection',
                      color: centerColor,
                      dashed: true,
                    ),
                  if (local == null) ...[
                    _TopologyLineLegend(
                      label: 'Reported links',
                      color: colors.primary,
                    ),
                    _TopologyLineLegend(
                      label: 'Offline',
                      color: colors.outline,
                      dotted: true,
                    ),
                  ] else ...[
                    _TopologyLineLegend(label: 'Direct', color: p.ok),
                    _TopologyLineLegend(
                      label: 'Multi-hop',
                      color: p.indigo,
                      dashed: true,
                    ),
                    _TopologyLineLegend(
                      label: 'Center relay',
                      color: p.warn,
                      dashed: true,
                    ),
                  ],
                ],
              ),
            ],
          ),
          Wrap(
            alignment: WrapAlignment.spaceBetween,
            crossAxisAlignment: WrapCrossAlignment.center,
            spacing: 10,
            runSpacing: 6,
            children: [
              SingleChildScrollView(
                scrollDirection: Axis.horizontal,
                child: CockpitChoice<_NodeFilter>(
                  label: tr(context, 'Mesh topology'),
                  value: _filter,
                  options: [
                    (
                      value: _NodeFilter.all,
                      label: '${tr(context, 'All')} ${ordered.length}',
                      dot: null,
                    ),
                    if (local == null)
                      (
                        value: _NodeFilter.online,
                        label: '${tr(context, 'Online')} $online',
                        dot: colors.primary,
                      )
                    else
                      for (final (filter, label, color) in [
                        (_NodeFilter.direct, 'Direct', colors.primary),
                        (_NodeFilter.mesh, 'Multi-hop', p.indigo),
                        (
                          _NodeFilter.relay,
                          'Relay',
                          CockpitPalette.of(context).warn,
                        ),
                      ])
                        (
                          value: filter,
                          label:
                              '${tr(context, label)} ${ordered.where((node) => _nodePath(node) == filter).length}',
                          dot: color,
                        ),
                    (
                      value: _NodeFilter.offline,
                      label:
                          '${tr(context, 'Offline')} ${ordered.length - online}',
                      dot: colors.outline,
                    ),
                  ],
                  onChanged: (value) => setState(() => _filter = value),
                ),
              ),
              Wrap(
                crossAxisAlignment: WrapCrossAlignment.center,
                spacing: 6,
                runSpacing: 6,
                children: [
                  CockpitSearchField(
                    controller: _search,
                    onChanged: (_) => setState(() {}),
                    hint: 'Search by name or address',
                    width: 186,
                  ),
                  if (filtered.length > 2) ...[
                    IconButton.outlined(
                      tooltip: tr(context, 'Previous node'),
                      style: compactCockpitButtonStyle(context, iconOnly: true),
                      icon: const Icon(Icons.chevron_left),
                      onPressed: selectedIndex > 0 ? () => step(-1) : null,
                    ),
                    IconButton.outlined(
                      tooltip: tr(context, 'Next node'),
                      style: compactCockpitButtonStyle(context, iconOnly: true),
                      icon: const Icon(Icons.chevron_right),
                      onPressed:
                          selectedIndex >= 0 &&
                              selectedIndex + 1 < filtered.length
                          ? () => step(1)
                          : null,
                    ),
                  ],
                  OutlinedButton(
                    onPressed: ordered.isEmpty ? null : openPicker,
                    style: compactCockpitButtonStyle(context),
                    child: Text(
                      '${tr(context, 'All nodes')} (${ordered.length})',
                    ),
                  ),
                ],
              ),
            ],
          ),
          _DesktopTopologyCanvas(
            nodes: visible,
            links: widget.links,
            center: center,
            showPathKinds: local != null,
            centerColor: centerColor,
            selectedKey: selectedKey,
            hiddenCount: hiddenCount,
            select: select,
            onOpenPicker: widget.nodes.isEmpty ? null : openPicker,
          ),
        ],
      ),
    );
    final card = Card(
      key: const ValueKey('mesh-topology-panel'),
      clipBehavior: Clip.antiAlias,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          LayoutBuilder(
            builder: (context, size) {
              final scale = MediaQuery.textScalerOf(context).scale(15) / 15;
              final split = size.maxWidth >= 1000 * scale;
              final detail = _TopologyDetails(
                key: const ValueKey('mesh-topology-detail'),
                node: selected,
                nodes: nodesByKey,
                links: widget.links,
                focusKey: focusKey,
                actions: selected == null
                    ? null
                    : widget.nodeActions?.call(selected),
              );
              if (!split) {
                return Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [content, const Divider(height: 1), detail],
                );
              }
              final detailWidth = (size.maxWidth * .28).clamp(300.0, 380.0);
              return Stack(
                children: [
                  PositionedDirectional(
                    top: 0,
                    bottom: 0,
                    end: detailWidth,
                    width: 1,
                    child: ColoredBox(color: colors.outlineVariant),
                  ),
                  Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Expanded(child: content),
                      SizedBox(width: detailWidth, child: detail),
                    ],
                  ),
                ],
              );
            },
          ),
          DecoratedBox(
            decoration: BoxDecoration(
              color: colors.surfaceContainer,
              border: Border(top: BorderSide(color: colors.outlineVariant)),
            ),
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 8),
              child: DefaultTextStyle.merge(
                style: theme.textTheme.bodySmall!.copyWith(
                  color: colors.onSurfaceVariant,
                ),
                child: Wrap(
                  alignment: WrapAlignment.spaceBetween,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  spacing: 18,
                  runSpacing: 6,
                  children: [
                    Wrap(
                      spacing: 18,
                      runSpacing: 6,
                      children: [
                        ...widget.metadata,
                        Text(
                          '${tr(context, 'Devices')}: ${widget.nodes.length}',
                        ),
                        Text('${tr(context, 'Links')}: ${widget.links.length}'),
                        if (hiddenCount > 0)
                          Text(
                            '${tr(context, 'Devices shown')}: ${visible.length} / ${filtered.length}',
                          ),
                      ],
                    ),
                    ?widget.action,
                  ],
                ),
              ),
            ),
          ),
        ],
      ),
    );
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: 12,
      children: [
        ?widget.above?.call(selected),
        card,
        ?widget.below?.call(selected),
      ],
    );
  }
}

class _DesktopTopologyCanvas extends StatefulWidget {
  const _DesktopTopologyCanvas({
    required this.nodes,
    required this.links,
    required this.center,
    required this.centerColor,
    required this.selectedKey,
    required this.hiddenCount,
    required this.select,
    this.onOpenPicker,
    this.showPathKinds = false,
  });

  final List<Json> nodes;
  final List<Json> links;
  final TopologyCenter? center;
  final Color centerColor;
  final Object? selectedKey;
  final int hiddenCount;
  final ValueChanged<Json> select;
  final VoidCallback? onOpenPicker;
  final bool showPathKinds;

  @override
  State<_DesktopTopologyCanvas> createState() => _DesktopTopologyCanvasState();
}

class _DesktopTopologyCanvasState extends State<_DesktopTopologyCanvas> {
  final _zoomCtrl = TransformationController();

  @override
  void dispose() {
    _zoomCtrl.dispose();
    super.dispose();
  }

  double get _scale => _zoomCtrl.value.getMaxScaleOnAxis().clamp(0.65, 2.2);

  void _zoomBy(double delta, Size viewport) {
    final current = _scale;
    final next = (current + delta).clamp(0.65, 2.2);
    final factor = next / current;
    final cx = viewport.width / 2;
    final cy = viewport.height / 2;
    final scaleMatrix = Matrix4.translationValues(cx, cy, 0)
      ..multiply(Matrix4.diagonal3Values(factor, factor, 1))
      ..multiply(Matrix4.translationValues(-cx, -cy, 0));
    _zoomCtrl.value = scaleMatrix..multiply(_zoomCtrl.value);
  }

  void _resetZoom() {
    _zoomCtrl.value = Matrix4.identity();
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colors = theme.colorScheme;
    final nodes = widget.nodes;
    final links = widget.links;
    final center = widget.center;
    final centerColor = widget.centerColor;
    final palette = widget.showPathKinds ? CockpitPalette.of(context) : null;
    final selectedKey = widget.selectedKey;

    return Material(
      color: palette == null
          ? colors.surfaceContainer
          : Color.alphaBlend(
              palette.canvas.withValues(alpha: .65),
              palette.card,
            ),
      shape: RoundedRectangleBorder(
        side: BorderSide(color: colors.outlineVariant),
        borderRadius: BorderRadius.circular(12),
      ),
      clipBehavior: Clip.antiAlias,
      child: nodes.isEmpty && center == null
          ? SizedBox(
              height: 360,
              child: Stack(
                children: [
                  _topologyDotBackdrop(colors.outline, palette != null),
                  Center(child: Text(tr(context, 'No devices in the current topology'))),
                ],
              ),
            )
          : LayoutBuilder(
              builder: (context, size) {
                final scale = MediaQuery.textScalerOf(context).scale(15) / 15;
                final focusKey = _topologyAnchor(nodes, center);
                final focusLinks = {
                  for (final link in links)
                    if (link['a'] == focusKey)
                      link['b']: link
                    else if (link['b'] == focusKey)
                      link['a']: link,
                };
                if (size.maxWidth < 420 * scale) {
                  final merged = nodes.any(_isCenterMember);
                  return Padding(
                    key: const ValueKey('mesh-topology-node-list'),
                    padding: const EdgeInsets.all(10),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      spacing: 8,
                      children: [
                        if (center != null && !merged)
                          SizedBox(
                            height: 54 * scale,
                            child: _TopologyCenterTile(
                              center: center,
                              color: centerColor,
                            ),
                          ),
                        if (nodes.isEmpty)
                          Text(
                            tr(context, 'No devices in the current topology'),
                          ),
                        for (final node in nodes)
                          _TopologyNodeTile(
                            node: node,
                            selected: selectedKey == node['key'],
                            local:
                                node['key'] ==
                                (center?.localNodeKey ??
                                    (palette == null ? null : focusKey)),
                            report: focusLinks[node['key']],
                            center: center,
                            showSummary: true,
                            onTap: () => widget.select(node),
                          ),
                        if (widget.hiddenCount > 0 &&
                            widget.onOpenPicker != null)
                          SizedBox(
                            height: 44 * scale,
                            child: _TopologyMoreTile(
                              count: widget.hiddenCount,
                              onTap: widget.onOpenPicker!,
                            ),
                          ),
                      ],
                    ),
                  );
                }
                final layout = _TopologyLayout(
                  size.maxWidth,
                  scale,
                  nodes,
                  center,
                  links: links,
                  hiddenPeerCount: widget.hiddenCount,
                  compact: widget.showPathKinds,
                );
                final stageHeight = math.max(360.0, layout.height);
                final centerMembers = _centerControlTargets(
                  center,
                  nodes,
                  links,
                ).map(_nodeLabel).join(', ');
                final viewport = Size(size.maxWidth, stageHeight);

                final canvasContent = SizedBox(
                  key: const ValueKey('mesh-topology-canvas'),
                  width: layout.width,
                  height: layout.height,
                  child: Semantics(
                    label: centerMembers.isEmpty
                        ? null
                        : '${tr(context, 'Center connection')}: $centerMembers',
                    child: CustomPaint(
                      painter: _DesktopTopologyLinks(
                        links,
                        layout.nodes,
                        selectedKey,
                        colors.primary,
                        colors.outline,
                        colors.surface,
                        {
                          for (final node in nodes)
                            if (node['online'] == true) node['key'],
                        },
                        centerPaths: layout.centerPaths,
                        centerColor: centerColor,
                        palette: palette,
                      ),
                      child: GestureDetector(
                        behavior: HitTestBehavior.translucent,
                        onTapUp: (event) {
                          final otherKey = layout.businessPeerAt(
                            links,
                            event.localPosition,
                          );
                          final node = nodes
                              .where((n) => n['key'] == otherKey)
                              .firstOrNull;
                          if (node != null) widget.select(node);
                        },
                        child: Stack(
                          children: [
                            if (layout.centerTile case final centerTile?)
                              Positioned.fromRect(
                                rect: centerTile,
                                child: _TopologyCenterTile(
                                  center: center!,
                                  color: centerColor,
                                ),
                              ),
                            if (nodes.isEmpty)
                              Positioned(
                                left: 12,
                                right: 12,
                                bottom: 12,
                                child: Text(
                                  tr(
                                    context,
                                    'No devices in the current topology',
                                  ),
                                  textAlign: TextAlign.center,
                                ),
                              ),
                            for (final node in nodes)
                              Positioned.fromRect(
                                rect: layout.nodes[node['key']]!,
                                child: _TopologyNodeTile(
                                  node: node,
                                  selected: selectedKey == node['key'],
                                  local:
                                      node['key'] ==
                                      (center?.localNodeKey ??
                                          (palette == null ? null : focusKey)),
                                  report: focusLinks[node['key']],
                                  center: center,
                                  showSummary:
                                      layout.corridorWidth < 130 ||
                                      (focusLinks.length > 3 &&
                                          selectedKey != node['key']),
                                  onTap: () => widget.select(node),
                                ),
                              ),
                            if (layout.moreTile case final moreRect?)
                              Positioned.fromRect(
                                rect: moreRect,
                                child: _TopologyMoreTile(
                                  count: widget.hiddenCount,
                                  onTap: widget.onOpenPicker ?? () {},
                                ),
                              ),
                            if (layout.corridorWidth >= 130)
                              for (final link in links)
                                if (link['a'] == focusKey ||
                                    link['b'] == focusKey)
                                  ..._buildLinkPills(
                                    link: link,
                                    focusKey: focusKey,
                                    selectedKey: selectedKey,
                                    nodes: nodes,
                                    bounds: layout.nodes,
                                    showAll: focusLinks.length <= 3,
                                    onlineColor: _businessPathColor(
                                      link,
                                      palette,
                                      colors.primary,
                                    ),
                                    select: widget.select,
                                  ),
                          ],
                        ),
                      ),
                    ),
                  ),
                );

                return SizedBox(
                  height: stageHeight,
                  child: Stack(
                    children: [
                      _topologyDotBackdrop(colors.outline, palette != null),
                      ClipRect(
                        child: InteractiveViewer(
                          transformationController: _zoomCtrl,
                          scaleEnabled: false,
                          minScale: 0.65, maxScale: 2.2,
                          boundaryMargin: const EdgeInsets.all(140),
                          child: SizedBox(width: size.maxWidth, height: stageHeight, child: Center(child: canvasContent)),
                        ),
                      ),
                      if (nodes.isNotEmpty)
                        PositionedDirectional(
                          end: 10,
                          bottom: 10,
                          child: ValueListenableBuilder<Matrix4>(
                            valueListenable: _zoomCtrl,
                            builder: (_, _, _) => _TopologyZoomControls(
                              scale: _scale,
                              onZoomOut: () => _zoomBy(-0.2, viewport),
                              onReset: _resetZoom,
                              onZoomIn: () => _zoomBy(0.2, viewport),
                            ),
                          ),
                        ),
                    ],
                  ),
                );
              },
            ),
    );
  }

  List<Widget> _buildLinkPills({
    required Json link,
    required Object? focusKey,
    required Object? selectedKey,
    required List<Json> nodes,
    required Map<Object?, Rect> bounds,
    required bool showAll,
    required Color onlineColor,
    required ValueChanged<Json> select,
  }) {
    final otherKey = link['a'] == focusKey ? link['b'] : link['a'];
    if (!showAll && otherKey != selectedKey) return const [];
    final otherNode = nodes.where((n) => n['key'] == otherKey).firstOrNull;
    if (otherNode != null && _isCenterMember(otherNode)) return const [];
    final cable = _businessCableFor(link, bounds);
    final summary = _linkSummary(context, link);
    if (otherNode == null || cable == null || summary.isEmpty) return const [];
    final anchorNode = nodes.where((n) => n['key'] == focusKey).firstOrNull;
    final bothOnline =
        otherNode['online'] == true && anchorNode?['online'] == true;
    if (!bothOnline) return const [];
    final selected = otherKey == selectedKey || focusKey == selectedKey;
    return [
      Positioned(
        left: cable.midpoint.dx - 80,
        top: cable.midpoint.dy - 14,
        width: 160,
        height: 28,
        child: Center(
          child: _TopologyLinkPill(
            label: summary,
            color: onlineColor,
            selected: selected,
            onTap: () => select(otherNode),
          ),
        ),
      ),
    ];
  }
}

const _mapBackground = Color(0xff142139);
const _mapText = Color(0xffedf2ff);
const _mapAccent = Color(0xff91adff);
const _mapOffline = Color(0xffa5b2cb);

String _nodeLabel(Json node) => '${node['name'] ?? node['ip'] ?? '—'}';
