part of 'topology_preview.dart';

Object? _topologyAnchor(List<Json> nodes, TopologyCenter? center) =>
    nodes
        .where((node) => node['key'] == center?.localNodeKey)
        .firstOrNull?['key'] ??
    nodes.firstOrNull?['key'];

bool _hasCenterControlLink(TopologyCenter? center, Json node) =>
    center != null &&
    node['online'] == true &&
    (center.localNodeKey.isEmpty || center.relayConnected == true);

class _TopologyLayout {
  _TopologyLayout(
    double availableWidth,
    double scale,
    List<Json> visible,
    TopologyCenter? center, {
    required List<Json> links,
    int hiddenPeerCount = 0,
    bool compact = false,
  }) : width = math.min(availableWidth, math.max(820.0, 720 * scale)),
       anchor = _topologyAnchor(visible, center) {
    const inset = 18.0;
    const rowGap = 10.0;
    final group = visible.where((node) => node['key'] != anchor).toList();
    final totalSlots = group.length + (hiddenPeerCount > 0 ? 1 : 0);
    final rightInset = totalSlots > 1 ? 28.0 : 18.0;

    final merged = visible.where(_isCenterMember).firstOrNull;
    if (center != null && merged == null) {
      final centerHeight = math.max(46.0, 42 * scale);
      final centerWidth = math.max(
        0.0,
        math.min(width - 2 * inset, math.max(396.0, 350 * scale)),
      );
      centerTile = Rect.fromLTWH(
        (width - centerWidth) / 2,
        inset,
        centerWidth,
        centerHeight,
      );
    }

    if (visible.isEmpty) {
      corridorWidth = 0;
      height = 200.0;
      moreTile = null;
      return;
    }

    final bodyTop = centerTile != null ? centerTile!.bottom + 32 : 16.0;
    final corridor = width >= 560 ? math.max(150.0, width * 0.28) : 44.0;
    final nodeWidth = math.max(
      120.0,
      math.min(232.0, (width - inset - rightInset - corridor) / 2),
    );
    final rowHeight = totalSlots >= 4 ? 50.0 : (totalSlots == 3 ? 56.0 : 68.0);
    final anchorHeight = 72.0;
    final branchHeight =
        rowHeight * totalSlots + rowGap * math.max(0, totalSlots - 1);
    height = compact
        ? math.max(220.0, bodyTop + math.max(anchorHeight, branchHeight) + 22)
        : 340.0;
    final axis = bodyTop + (height - bodyTop - 16.0) / 2;

    nodes[anchor] = Rect.fromLTWH(
      totalSlots == 0 ? (width - nodeWidth) / 2 : inset,
      axis - anchorHeight / 2,
      nodeWidth,
      anchorHeight,
    );
    for (final (index, node) in group.indexed) {
      nodes[node['key']] = Rect.fromLTWH(
        width - rightInset - nodeWidth,
        axis - branchHeight / 2 + index * (rowHeight + rowGap),
        nodeWidth,
        rowHeight,
      );
    }
    moreTile = hiddenPeerCount > 0
        ? Rect.fromLTWH(
            width - rightInset - nodeWidth,
            axis - branchHeight / 2 + group.length * (rowHeight + rowGap),
            nodeWidth,
            rowHeight,
          )
        : null;
    corridorWidth = group.isEmpty
        ? 0.0
        : (nodes[group.first['key']]!.left - nodes[anchor]!.right);

    if (centerTile case final tile?) {
      final anchorNode = visible.where((n) => n['key'] == anchor).firstOrNull;
      if (anchorNode != null && _hasCenterControlLink(center, anchorNode)) {
        final anchorRect = nodes[anchor]!;
        centerPaths.add(
          _verticalCable(
            Offset(tile.left + tile.width * 0.28, tile.bottom),
            anchorRect.topCenter,
          ),
        );
      }
      final onlinePeers = group
          .where((n) => _hasCenterControlLink(center, n))
          .toList();
      if (onlinePeers.length == 1) {
        final peerRect = nodes[onlinePeers.first['key']]!;
        centerPaths.add(
          _verticalCable(
            Offset(tile.right - tile.width * 0.28, tile.bottom),
            peerRect.topCenter,
          ),
        );
      } else if (onlinePeers.length > 1) {
        final spineX = width - 12;
        final sx = tile.right - tile.width * 0.22;
        final sy = tile.bottom;
        final elbowY = sy + 20;
        final lastY = nodes[onlinePeers.last['key']]!.center.dy;
        final spineEndY = math.max(elbowY, lastY);
        centerPaths.add(
          Path()
            ..moveTo(sx, sy)
            ..cubicTo(sx, elbowY, spineX, sy, spineX, elbowY)
            ..lineTo(spineX, spineEndY),
        );
        for (final peer in onlinePeers) {
          final rect = nodes[peer['key']]!;
          centerPaths.add(
            Path()
              ..moveTo(spineX, rect.center.dy)
              ..lineTo(rect.right, rect.center.dy),
          );
        }
      }
    } else if (center != null && merged != null) {
      final hub = nodes[merged['key']]!;
      for (final target in _centerControlTargets(center, visible, links)) {
        final rect = nodes[target['key']]!;
        if (hub.left == rect.left) {
          centerPaths.add(
            Path()
              ..moveTo(hub.right, hub.center.dy)
              ..cubicTo(
                width,
                hub.center.dy,
                width,
                rect.center.dy,
                rect.right,
                rect.center.dy,
              ),
          );
        } else {
          centerPaths.add(_verticalCable(hub.topCenter, rect.topCenter));
        }
      }
    }
  }

  final double width;
  final Object? anchor;
  final nodes = <Object?, Rect>{};
  late final double height;
  late final double corridorWidth;
  Rect? centerTile;
  late final Rect? moreTile;
  final centerPaths = <Path>[];

  Object? businessPeerAt(List<Json> links, Offset position) {
    Object? closest;
    var distance = 144.0;
    for (final link in links) {
      final other = link['a'] == anchor
          ? link['b']
          : (link['b'] == anchor ? link['a'] : null);
      if (other == null) continue;
      final cable = _businessCableFor(link, nodes);
      if (cable == null) continue;
      for (final metric in cable.path.computeMetrics()) {
        for (var offset = 0.0; offset <= metric.length; offset += 4) {
          final point = metric.getTangentForOffset(offset)!.position;
          final squared = (position - point).distanceSquared;
          if (squared >= distance) continue;
          distance = squared;
          closest = other;
        }
      }
    }
    return closest;
  }
}

Path _verticalCable(Offset start, Offset end) {
  final midY = (start.dy + end.dy) / 2;
  return Path()
    ..moveTo(start.dx, start.dy)
    ..cubicTo(start.dx, midY, end.dx, midY, end.dx, end.dy);
}

({Path path, Offset start, Offset end, Offset midpoint, bool sameColumn})?
_businessCableFor(Json link, Map<Object?, Rect> bounds) {
  final a = bounds[link['a']];
  final b = bounds[link['b']];
  if (a == null || b == null || a == b) return null;
  final left = a.left <= b.left ? a : b;
  final right = identical(left, a) ? b : a;
  final sameColumn = left.left == right.left;
  final start = sameColumn ? left.centerLeft : left.centerRight;
  final end = right.centerLeft;
  final bend = sameColumn
      ? start.dx - math.min(96.0, 36 + (end.dy - start.dy).abs() * .35)
      : (start.dx + end.dx) / 2;
  final path = Path()
    ..moveTo(start.dx, start.dy)
    ..cubicTo(bend, start.dy, bend, end.dy, end.dx, end.dy);
  final midpoint = Offset(bend, (start.dy + end.dy) / 2);
  return (
    path: path,
    start: start,
    end: end,
    midpoint: midpoint,
    sameColumn: sameColumn,
  );
}

Color _businessPathColor(Json link, CockpitPalette? palette, Color fallback) {
  if (palette == null) return fallback;
  return switch (link['proto']) {
    'peer-relay' => palette.indigo,
    'relay' => palette.warn,
    _ => palette.ok,
  };
}

Widget _topologyDotBackdrop(Color color, bool compact) => Positioned.fill(
  child: CustomPaint(
    painter: _TopologyDotGridPainter(
      color: color,
      spacing: compact ? 12.0 : 18.0,
    ),
  ),
);

class _TopologyDotGridPainter extends CustomPainter {
  const _TopologyDotGridPainter({
    required this.color,
    required this.spacing,
  });

  final Color color;
  final double spacing;

  @override
  void paint(Canvas canvas, Size size) {
    final dotPaint = Paint()..color = color.withValues(alpha: .16);
    for (var y = 12.0; y < size.height; y += spacing) {
      for (var x = 12.0; x < size.width; x += spacing) {
        canvas.drawCircle(Offset(x, y), .8, dotPaint);
      }
    }
  }

  @override
  bool shouldRepaint(_TopologyDotGridPainter old) =>
      old.color != color || old.spacing != spacing;
}

class _DesktopTopologyLinks extends CustomPainter {
  const _DesktopTopologyLinks(
    this.links,
    this.bounds,
    this.selected,
    this.color,
    this.offlineColor,
    this.surfaceColor,
    this.online, {
    required this.centerPaths,
    required this.centerColor,
    this.palette,
  });

  final List<Json> links;
  final Map<Object?, Rect> bounds;
  final Object? selected;
  final Color color;
  final Color offlineColor;
  final Color surfaceColor;
  final Set<Object?> online;
  final List<Path> centerPaths;
  final Color centerColor;
  final CockpitPalette? palette;

  @override
  void paint(Canvas canvas, Size size) {
    final stroke = Paint()
      ..style = PaintingStyle.stroke
      ..strokeCap = StrokeCap.round;
    for (final path in centerPaths) {
      stroke
        ..color = centerColor.withValues(alpha: .55)
        ..strokeWidth = 1.35;
      _drawBrokenLine(canvas, path, stroke, segment: 4, stride: 8);
    }

    final portFill = Paint()..color = surfaceColor;
    final portRing = Paint()..style = PaintingStyle.stroke;
    for (final link in links) {
      final cable = _businessCableFor(link, bounds);
      if (cable == null) continue;
      final (:path, :start, :end, midpoint: _, sameColumn: _) = cable;
      final focused = link['a'] == selected || link['b'] == selected;
      final offline =
          !online.contains(link['a']) || !online.contains(link['b']);
      final linkColor = _businessPathColor(link, palette, color);
      final baseColor = (offline ? offlineColor : linkColor).withValues(
        alpha: focused ? .95 : .38,
      );
      if (focused && !offline) {
        stroke
          ..strokeWidth = 7
          ..color = linkColor.withValues(alpha: .14);
        canvas.drawPath(path, stroke);
      }
      stroke
        ..strokeWidth = focused ? 2.4 : 1.6
        ..color = baseColor;
      if (offline) {
        _drawBrokenLine(canvas, path, stroke, segment: 2, stride: 6);
      } else if (palette != null && isRelayedPeerPath(link['proto'])) {
        _drawBrokenLine(canvas, path, stroke, segment: 6, stride: 10);
      } else {
        canvas.drawPath(path, stroke);
      }
      portRing
        ..color = baseColor
        ..strokeWidth = focused ? 2.0 : 1.5;
      final r = focused ? 4.2 : 3.2;
      canvas.drawCircle(start, r, portFill);
      canvas.drawCircle(start, r, portRing);
      canvas.drawCircle(end, r, portFill);
      canvas.drawCircle(end, r, portRing);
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
      oldDelegate.surfaceColor != surfaceColor ||
      oldDelegate.online != online ||
      oldDelegate.centerPaths != centerPaths ||
      oldDelegate.centerColor != centerColor ||
      oldDelegate.palette != palette;
}

class _Legend extends StatelessWidget {
  const _Legend({required this.label, required this.icon, this.online = false});

  final String label;
  final IconData icon;
  final bool online;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Row(
      mainAxisSize: MainAxisSize.min,
      spacing: 7,
      children: [
        Icon(
          icon,
          size: 12,
          color: online ? theme.colorScheme.primary : theme.colorScheme.outline,
        ),
        Text(tr(context, label), style: theme.textTheme.bodySmall),
      ],
    );
  }
}
