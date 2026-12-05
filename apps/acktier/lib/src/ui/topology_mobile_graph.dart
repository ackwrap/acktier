part of 'topology_preview.dart';

double _mobileTopologyHeight(
  double width,
  TextScaler scaler,
  List<Json> nodes,
) {
  final base =
      (width >= 550 ? 284.0 : 220.0) + math.max(0.0, scaler.scale(13) - 13) * 2;
  if (!nodes.any(_isCenterMember)) return base;
  return math.max(
    base,
    (nodes.length / 3).ceil() * (30 + 5 * scaler.scale(12)),
  );
}

class _TopologyGraph extends CustomPainter {
  const _TopologyGraph(
    this.nodes,
    this.links,
    this.labelStyle,
    this.scaler,
    this.labels,
    this.center,
  );

  final List<Json> nodes;
  final List<Json> links;
  final TextStyle? labelStyle;
  final TextScaler scaler;
  final Map<Object?, String> labels;
  final TopologyCenter? center;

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
      final markerOffset = scaler.scale(_isCenterMember(node) ? 25 : 6.5);
      points[node['key']] = Offset(
        left + (i % columns + .5) * cellWidth,
        (row + .5) * cellHeight - markerOffset,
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
      canvas.drawPath(_mobileCable(a, b), cable);
    }
    final hub = nodes.where(_isCenterMember).firstOrNull;
    if (hub != null) {
      final start = points[hub['key']]!;
      cable.color = _mapAccent;
      for (final target in _centerControlTargets(center, nodes, links)) {
        final path = _mobileCable(start, points[target['key']]!);
        for (final segment in path.computeMetrics()) {
          for (double offset = 0; offset < segment.length; offset += 9) {
            canvas.drawPath(segment.extractPath(offset, offset + 4), cable);
          }
        }
      }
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
          text: labels[node['key']],
          style: labelStyle?.copyWith(
            color: online ? _mapText : _mapOffline,
            fontWeight: FontWeight.w600,
          ),
        ),
        textScaler: scaler,
        textDirection: TextDirection.ltr,
        textAlign: TextAlign.center,
        maxLines: _isCenterMember(node) ? 5 : 1,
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

  Path _mobileCable(Offset a, Offset b) {
    final mid = (a.dx + b.dx) / 2;
    return Path()
      ..moveTo(a.dx, a.dy)
      ..cubicTo(mid, a.dy, mid, b.dy, b.dx, b.dy);
  }

  @override
  bool shouldRepaint(covariant _TopologyGraph oldDelegate) =>
      oldDelegate.nodes != nodes ||
      oldDelegate.links != links ||
      oldDelegate.labelStyle != labelStyle ||
      oldDelegate.scaler != scaler ||
      oldDelegate.labels != labels ||
      oldDelegate.center != center;
}
