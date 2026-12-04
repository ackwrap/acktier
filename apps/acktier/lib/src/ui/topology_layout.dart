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
    TopologyCenter? center,
  ) : width = math.min(availableWidth, math.max(740.0, 640 * scale)),
      anchor = _topologyAnchor(visible, center) {
    const inset = 14.0;
    const gap = 22.0;
    const rowGap = 10.0;
    final group = visible.where((node) => node['key'] != anchor).toList();
    final rowHeight = math.max(74.0, 57 * scale + 14);
    final centerHeight = math.max(78.0, 58 * scale + 16);
    final centerWidth = math.max(
      0.0,
      math.min(width - 2 * inset, math.max(192.0, 163 * scale)),
    );
    final alongside =
        center != null && visible.isNotEmpty && width >= 555 * scale;
    final stacked = center != null && !alongside;
    final nodeWidth = math.max(
      0.0,
      math.min(
        244.0,
        (width - 2 * inset - (alongside ? centerWidth + 2 * gap : gap)) / 2,
      ),
    );
    final bodyTop = inset + (stacked ? centerHeight + gap : 0);
    final branchHeight =
        rowHeight * group.length + rowGap * math.max(0, group.length - 1);
    final bodyHeight = math.max(
      math.max(rowHeight, branchHeight),
      alongside ? centerHeight : 0.0,
    );
    final axis = bodyTop + bodyHeight / 2;

    if (center != null) {
      centerTile = Rect.fromLTWH(
        (width - centerWidth) / 2,
        alongside ? axis - centerHeight / 2 : inset,
        centerWidth,
        centerHeight,
      );
      centerObstacle = alongside ? centerTile : null;
    }
    if (visible.isEmpty) {
      height = centerHeight + inset * 2 + math.max(24.0, 20 * scale);
      return;
    }

    final sidebarWidth = alongside
        ? nodeWidth
        : math.min(width - 2 * inset, math.max(nodeWidth, 166 * scale));
    nodes[anchor] = Rect.fromLTWH(
      group.isEmpty && !alongside ? (width - sidebarWidth) / 2 : inset,
      axis - rowHeight / 2,
      group.isEmpty ? sidebarWidth : nodeWidth,
      rowHeight,
    );
    for (final (index, node) in group.indexed) {
      nodes[node['key']] = Rect.fromLTWH(
        width - nodeWidth - inset,
        axis - branchHeight / 2 + index * (rowHeight + rowGap),
        nodeWidth,
        rowHeight,
      );
    }
    height = math.max(
      bodyTop + bodyHeight + inset,
      (centerObstacle?.bottom ?? 0) + (group.isEmpty ? inset : 32),
    );
    if (centerTile case final tile?) {
      for (final node in visible.where(
        (n) => _hasCenterControlLink(center, n),
      )) {
        final rect = nodes[node['key']]!;
        final left = rect.center.dx < tile.center.dx;
        centerLinks.add(
          alongside
              ? (
                  from: (left ? tile.centerLeft : tile.centerRight).translate(
                    0,
                    -12,
                  ),
                  to: (left ? rect.centerRight : rect.centerLeft).translate(
                    0,
                    -12,
                  ),
                )
              : (
                  from: tile.bottomCenter.translate(left ? -16 : 16, 0),
                  to: rect.topCenter,
                ),
        );
      }
    }
  }

  final double width;
  final Object? anchor;
  final nodes = <Object?, Rect>{};
  late final double height;
  Rect? centerTile;
  Rect? centerObstacle;
  final centerLinks = <({Offset from, Offset to})>[];

  Object? businessPeerAt(List<Json> links, Offset position) {
    Object? closest;
    var distance = 64.0;
    for (final link in links) {
      final other = link['a'] == anchor
          ? link['b']
          : (link['b'] == anchor ? link['a'] : null);
      if (other == null) continue;
      final cable = _businessCableFor(link, nodes, centerObstacle);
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

({Path path, Offset start, Offset end})? _businessCableFor(
  Json link,
  Map<Object?, Rect> bounds,
  Rect? centerObstacle,
) {
  final a = bounds[link['a']];
  final b = bounds[link['b']];
  if (a == null || b == null || a == b) return null;
  final left = a.left <= b.left ? a : b;
  final right = identical(left, a) ? b : a;
  final sameColumn = left.left == right.left;
  final start = sameColumn ? left.centerLeft : left.centerRight;
  final end = right.centerLeft;
  final bend = sameColumn
      ? start.dx - math.min(120, 30 + (end.dy - start.dy).abs() * .45)
      : (start.dx + end.dx) / 2;
  return (
    path: _topologyBusinessCable(start, end, bend, centerObstacle),
    start: start,
    end: end,
  );
}

Path _topologyBusinessCable(
  Offset start,
  Offset end,
  double bend,
  Rect? center,
) {
  final path = Path()..moveTo(start.dx, start.dy);
  if (center != null && start.dx < center.left && end.dx > center.right) {
    final rail = center.bottom + 16;
    final left = center.left - 10;
    final right = center.right + 10;
    return path
      ..cubicTo(left, start.dy, left, rail, center.left, rail)
      ..lineTo(center.right, rail)
      ..cubicTo(right, rail, right, end.dy, end.dx, end.dy);
  }
  return path..cubicTo(bend, start.dy, bend, end.dy, end.dx, end.dy);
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
