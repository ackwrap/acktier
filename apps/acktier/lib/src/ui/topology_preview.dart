import 'dart:math' as math;

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import 'peer_transport_control.dart';
import '../services/center.dart';
import 'cockpit_controls.dart';
import 'shared.dart';
import 'theme.dart';

part 'topology_desktop_details.dart';
part 'topology_layout.dart';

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
  });

  final Json? topology;
  final TopologyCenter? desktopCenter;
  final List<Widget> desktopMetadata;
  final Widget? desktopAction;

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
    final nodes = rows(topology?['nodes']);
    final links = rows(topology?['links']);
    if (isDesktopConsole(context)) {
      return _DesktopTopology(
        nodes: nodes,
        links: links,
        center: desktopCenter,
        metadata: desktopMetadata,
        action: desktopAction,
      );
    }
    final visible = nodes.take(9).toList(growable: false);
    final keys = visible.map((node) => node['key']).toSet();
    final visibleLinks = links
        .where((link) => keys.contains(link['a']) && keys.contains(link['b']))
        .toList(growable: false);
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
                return '${_nodeLabel(node)}: $state';
              })
              .join(', '),
          child: LayoutBuilder(
            builder: (context, size) {
              final scaler = MediaQuery.textScalerOf(context);
              final height =
                  (size.maxWidth >= 550 ? 284.0 : 220.0) +
                  math.max(0.0, scaler.scale(13) - 13) * 2;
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

enum _NodeFilter { all, online, offline }

class _DesktopTopology extends StatefulWidget {
  const _DesktopTopology({
    required this.nodes,
    required this.links,
    required this.center,
    required this.metadata,
    this.action,
  });

  final List<Json> nodes;
  final List<Json> links;
  final TopologyCenter? center;
  final List<Widget> metadata;
  final Widget? action;

  @override
  State<_DesktopTopology> createState() => _DesktopTopologyState();
}

class _DesktopTopologyState extends State<_DesktopTopology> {
  static const _pageSize = 7;
  _NodeFilter _filter = _NodeFilter.all;
  int _page = 0;
  Object? _selectedKey;

  List<Json> _orderedNodes() => [
    for (final node in widget.nodes)
      if (node['online'] == true) node,
    for (final node in widget.nodes)
      if (node['online'] != true) node,
  ];

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colors = theme.colorScheme;
    final center = widget.center;
    final centerColor = CockpitPalette.of(context).indigo;
    final ordered = _orderedNodes();
    final online = ordered.where((node) => node['online'] == true).length;
    final filtered = switch (_filter) {
      _NodeFilter.all => ordered,
      _NodeFilter.online => ordered.sublist(0, online),
      _NodeFilter.offline => ordered.sublist(online),
    };
    final pages = math.max(1, (filtered.length / _pageSize).ceil());
    final page = _page.clamp(0, pages - 1);
    final visible = filtered.skip(page * _pageSize).take(_pageSize).toList();
    final selected =
        visible.where((node) => node['key'] == _selectedKey).firstOrNull ??
        visible.firstOrNull;
    final selectedKey = selected?['key'];
    final selectedIndex = filtered.indexWhere(
      (node) => node['key'] == selectedKey,
    );
    final nodesByKey = {for (final node in widget.nodes) node['key']: node};
    final focusKey = _topologyAnchor(visible, center);
    void step(int offset) {
      final index = selectedIndex + offset;
      setState(() {
        _page = index ~/ _pageSize;
        _selectedKey = filtered[index]['key'];
      });
    }

    Future<void> openPicker() async {
      final node = await showDialog<Json>(
        context: context,
        builder: (_) =>
            _TopologyPicker(nodes: ordered, selectedKey: selectedKey),
      );
      if (!mounted || node == null) return;
      final index = _orderedNodes().indexWhere(
        (entry) => entry['key'] == node['key'],
      );
      if (index < 0) return;
      setState(() {
        _filter = _NodeFilter.all;
        _page = index ~/ _pageSize;
        _selectedKey = node['key'];
      });
    }

    final content = Padding(
      padding: const EdgeInsets.fromLTRB(24, 24, 24, 18),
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
              Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                spacing: 4,
                children: [
                  const SectionTitle('Mesh topology'),
                  Text(
                    tr(context, 'Select a node to inspect its reported links.'),
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: colors.onSurfaceVariant,
                    ),
                  ),
                ],
              ),
              Wrap(
                spacing: 12,
                runSpacing: 6,
                children: [
                  if (visible.any(
                    (node) => _hasCenterControlLink(center, node),
                  ))
                    _TopologyLineLegend(
                      label: 'Center connection',
                      color: centerColor,
                      dashed: true,
                    ),
                  _TopologyLineLegend(
                    label: 'Reported links',
                    color: colors.primary,
                  ),
                  _TopologyLineLegend(
                    label: 'Offline',
                    color: colors.outline,
                    dotted: true,
                  ),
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
              CockpitChoice<_NodeFilter>(
                label: tr(context, 'Mesh topology'),
                value: _filter,
                options: [
                  (
                    value: _NodeFilter.all,
                    label: '${tr(context, 'All')} ${widget.nodes.length}',
                    dot: null,
                  ),
                  (
                    value: _NodeFilter.online,
                    label: '${tr(context, 'Online')} $online',
                    dot: colors.primary,
                  ),
                  (
                    value: _NodeFilter.offline,
                    label:
                        '${tr(context, 'Offline')} ${widget.nodes.length - online}',
                    dot: colors.outline,
                  ),
                ],
                onChanged: (value) => setState(() {
                  _filter = value;
                  _page = 0;
                }),
              ),
              Wrap(
                crossAxisAlignment: WrapCrossAlignment.center,
                spacing: 5,
                children: [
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
                  OutlinedButton(
                    onPressed: widget.nodes.isEmpty ? null : openPicker,
                    style: compactCockpitButtonStyle(context),
                    child: Text(
                      '${tr(context, 'All nodes')} (${widget.nodes.length})',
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
            centerColor: centerColor,
            selectedKey: selectedKey,
            select: (node) => setState(() => _selectedKey = node['key']),
          ),
        ],
      ),
    );
    return Card(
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
                        if (pages > 1)
                          Text(
                            '${tr(context, 'Devices shown')}: ${page * _pageSize + 1}–${page * _pageSize + visible.length} / ${filtered.length}',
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
  }
}

class _DesktopTopologyCanvas extends StatelessWidget {
  const _DesktopTopologyCanvas({
    required this.nodes,
    required this.links,
    required this.center,
    required this.centerColor,
    required this.selectedKey,
    required this.select,
  });

  final List<Json> nodes;
  final List<Json> links;
  final TopologyCenter? center;
  final Color centerColor;
  final Object? selectedKey;
  final ValueChanged<Json> select;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colors = theme.colorScheme;
    return Material(
      color: colors.surfaceContainer,
      shape: RoundedRectangleBorder(
        side: BorderSide(color: colors.outlineVariant),
        borderRadius: BorderRadius.circular(12),
      ),
      clipBehavior: Clip.antiAlias,
      child: nodes.isEmpty && center == null
          ? Padding(
              padding: const EdgeInsets.all(36),
              child: Center(
                child: Text(tr(context, 'No devices in the current topology')),
              ),
            )
          : LayoutBuilder(
              builder: (context, size) {
                final scale = MediaQuery.textScalerOf(context).scale(15) / 15;
                final layout = _TopologyLayout(
                  size.maxWidth,
                  scale,
                  nodes,
                  center,
                );
                final focusKey = layout.anchor;
                final focusLinks = {
                  for (final link in links)
                    if (link['a'] == focusKey)
                      link['b']: link
                    else if (link['b'] == focusKey)
                      link['a']: link,
                };
                final centerMembers = nodes
                    .where((node) => _hasCenterControlLink(center, node))
                    .map(_nodeLabel)
                    .join(', ');
                return Align(
                  alignment: Alignment.topCenter,
                  child: SizedBox(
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
                          {
                            for (final node in nodes)
                              if (node['online'] == true) node['key'],
                          },
                          centerLinks: layout.centerLinks,
                          centerObstacle: layout.centerObstacle,
                          centerColor: centerColor,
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
                            if (node != null) select(node);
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
                                    local: node['key'] == center?.localNodeKey,
                                    report: focusLinks[node['key']],
                                    onTap: () => select(node),
                                  ),
                                ),
                            ],
                          ),
                        ),
                      ),
                    ),
                  ),
                );
              },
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
    required this.onTap,
  });

  final Json node;
  final bool selected;
  final bool local;
  final Json? report;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colors = theme.colorScheme;
    final online = node['online'] == true;
    final ip = node['ip'];
    final highlighted = selected || local;
    final meta = local
        ? tr(context, 'This device')
        : online
        ? _linkSummary(report)
        : tr(context, 'Offline');
    final address = ip is String ? ip : '';
    return Material(
      color: highlighted ? colors.surface : colors.surfaceContainerLow,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(10),
        side: BorderSide(
          color: highlighted ? colors.primary : colors.outlineVariant,
          width: highlighted ? 1.5 : 1,
        ),
      ),
      clipBehavior: Clip.antiAlias,
      child: Stack(
        alignment: AlignmentDirectional.centerStart,
        children: [
          if (local)
            PositionedDirectional(
              top: 14,
              bottom: 14,
              start: 0,
              width: 4,
              child: ColoredBox(color: colors.primary),
            ),
          ListTile(
            dense: true,
            isThreeLine: address.isNotEmpty && meta.isNotEmpty,
            selected: selected,
            selectedColor: colors.onSurface,
            minVerticalPadding: 0,
            minTileHeight: 0,
            minLeadingWidth: 8,
            horizontalTitleGap: 8,
            contentPadding: const EdgeInsets.symmetric(horizontal: 10),
            leading: Icon(
              Icons.circle,
              size: 10,
              color: online ? colors.primary : colors.outline,
            ),
            title: Text(
              _nodeLabel(node),
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: highlighted
                  ? theme.textTheme.bodySmall?.copyWith(
                      fontWeight: FontWeight.w700,
                    )
                  : theme.textTheme.bodySmall?.copyWith(
                      color: colors.onSurfaceVariant,
                    ),
            ),
            subtitle: address.isNotEmpty || meta.isNotEmpty
                ? Column(
                    mainAxisSize: MainAxisSize.min,
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      if (address.isNotEmpty)
                        Text(
                          address,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: theme.textTheme.bodySmall?.copyWith(
                            color: colors.onSurfaceVariant,
                          ),
                        ),
                      if (meta.isNotEmpty)
                        Text(
                          meta,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: theme.textTheme.bodySmall?.copyWith(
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

class _DesktopTopologyLinks extends CustomPainter {
  const _DesktopTopologyLinks(
    this.links,
    this.bounds,
    this.selected,
    this.color,
    this.offlineColor,
    this.online, {
    required this.centerLinks,
    this.centerObstacle,
    required this.centerColor,
  });

  final List<Json> links;
  final Map<Object?, Rect> bounds;
  final Object? selected;
  final Color color;
  final Color offlineColor;
  final Set<Object?> online;
  final List<({Offset from, Offset to})> centerLinks;
  final Rect? centerObstacle;
  final Color centerColor;

  @override
  void paint(Canvas canvas, Size size) {
    final stroke = Paint()
      ..style = PaintingStyle.stroke
      ..strokeCap = StrokeCap.round;
    for (final (:from, :to) in centerLinks) {
      final midX = (from.dx + to.dx) / 2;
      final midY = (from.dy + to.dy) / 2;
      final path = Path()..moveTo(from.dx, from.dy);
      if (centerObstacle != null) {
        path.cubicTo(midX, from.dy, midX, to.dy, to.dx, to.dy);
      } else {
        path.cubicTo(from.dx, midY, to.dx, midY, to.dx, to.dy);
      }
      stroke
        ..color = centerColor
        ..strokeWidth = 1.5;
      _drawBrokenLine(canvas, path, stroke, segment: 5, stride: 9);
    }
    final marker = Paint();
    for (final link in links) {
      final cable = _businessCableFor(link, bounds, centerObstacle);
      if (cable == null) continue;
      final (:path, :start, :end) = cable;
      final focused = link['a'] == selected || link['b'] == selected;
      final offline =
          !online.contains(link['a']) || !online.contains(link['b']);
      stroke
        ..strokeWidth = focused ? 2 : 1.5
        ..color = (offline ? offlineColor : color).withValues(
          alpha: focused ? .9 : .28,
        );
      if (offline) {
        _drawBrokenLine(canvas, path, stroke, segment: 1.5, stride: 6);
      } else {
        canvas.drawPath(path, stroke);
      }
      marker.color = stroke.color;
      canvas.drawCircle(start, focused ? 4 : 3, marker);
      canvas.drawCircle(end, focused ? 4 : 3, marker);
    }
  }

  void _drawBrokenLine(
    Canvas canvas,
    Path path,
    Paint stroke, {
    required double segment,
    required double stride,
  }) {
    for (final measure in path.computeMetrics()) {
      for (double offset = 0; offset < measure.length; offset += stride) {
        canvas.drawPath(
          measure.extractPath(
            offset,
            math.min(offset + segment, measure.length),
          ),
          stroke,
        );
      }
    }
  }

  @override
  bool shouldRepaint(covariant _DesktopTopologyLinks oldDelegate) =>
      oldDelegate.links != links ||
      oldDelegate.bounds != bounds ||
      oldDelegate.selected != selected ||
      oldDelegate.color != color ||
      oldDelegate.offlineColor != offlineColor ||
      oldDelegate.online != online ||
      oldDelegate.centerLinks != centerLinks ||
      oldDelegate.centerObstacle != centerObstacle ||
      oldDelegate.centerColor != centerColor;
}

const _mapBackground = Color(0xff142139);
const _mapText = Color(0xffedf2ff);
const _mapAccent = Color(0xff91adff);
const _mapOffline = Color(0xffa5b2cb);

String _nodeLabel(Json node) => '${node['name'] ?? node['ip'] ?? '—'}';

class _TopologyGraph extends CustomPainter {
  const _TopologyGraph(this.nodes, this.links, this.labelStyle, this.scaler);

  final List<Json> nodes;
  final List<Json> links;
  final TextStyle? labelStyle;
  final TextScaler scaler;

  @override
  void paint(Canvas canvas, Size size) {
    final grid = Paint()
      ..strokeWidth = 1
      ..color = const Color(0xff23334f);
    for (double x = 18; x < size.width; x += 24) {
      canvas.drawLine(Offset(x, 0), Offset(x, size.height), grid);
    }
    for (double y = 14; y < size.height; y += 24) {
      canvas.drawLine(Offset(0, y), Offset(size.width, y), grid);
    }
    if (nodes.isEmpty || size.width == 0) return;

    final columns = math.min(3, nodes.length);
    final rows = (nodes.length / columns).ceil();
    final cellWidth = size.width / columns;
    final cellHeight = size.height / rows;
    final points = <Object?, Offset>{};
    for (final (i, node) in nodes.indexed) {
      final row = i ~/ columns;
      final inRow = math.min(columns, nodes.length - row * columns);
      final left = (columns - inRow) * cellWidth / 2;
      points[node['key']] = Offset(
        left + (i % columns + .5) * cellWidth,
        (row + .5) * cellHeight - scaler.scale(13) / 2,
      );
    }

    final cable = Paint()
      ..strokeWidth = 1.7
      ..style = PaintingStyle.stroke
      ..color = const Color(0xff6d8deb);
    for (final link in links) {
      final a = points[link['a']];
      final b = points[link['b']];
      if (a == null || b == null) continue;
      final mid = (a.dx + b.dx) / 2;
      final trace = Path()
        ..moveTo(a.dx, a.dy)
        ..cubicTo(mid, a.dy, mid, b.dy, b.dx, b.dy);
      canvas.drawPath(trace, cable);
    }

    final background = Paint()..color = _mapBackground;
    final marker = Paint();
    final limit = math.max(1.0, math.min(148.0, cellWidth - 14));
    for (final node in nodes) {
      final point = points[node['key']]!;
      final online = node['online'] == true;
      final accent = online ? _mapAccent : _mapOffline;
      canvas.drawCircle(point, 11, background);
      canvas.drawCircle(
        point,
        7,
        marker
          ..style = online ? PaintingStyle.fill : PaintingStyle.stroke
          ..strokeWidth = 1.7
          ..color = accent,
      );
      final label = TextPainter(
        text: TextSpan(
          text: _nodeLabel(node),
          style: labelStyle?.copyWith(
            color: online ? _mapText : _mapOffline,
            fontWeight: FontWeight.w600,
          ),
        ),
        textScaler: scaler,
        textDirection: TextDirection.ltr,
        textAlign: TextAlign.center,
        maxLines: 1,
        ellipsis: '…',
      )..layout(maxWidth: limit);
      final origin = point.translate(-label.width / 2, 14);
      canvas.drawRect(
        Rect.fromLTWH(origin.dx - 4, origin.dy, label.width + 8, label.height),
        background,
      );
      label.paint(canvas, origin);
      label.dispose();
    }
  }

  @override
  bool shouldRepaint(covariant _TopologyGraph oldDelegate) =>
      oldDelegate.nodes != nodes ||
      oldDelegate.links != links ||
      oldDelegate.labelStyle != labelStyle ||
      oldDelegate.scaler != scaler;
}
