import 'dart:math' as math;

import 'package:material_ui/material_ui.dart';

import 'theme.dart';

/// Smooth cubic Bezier area sparkline for KPI cards.
class CockpitSparkline extends StatelessWidget {
  const CockpitSparkline({
    super.key,
    required this.values,
    this.color,
    this.width = 74,
    this.height = 34,
  });

  final List<double> values;
  final Color? color;
  final double width;
  final double height;

  @override
  Widget build(BuildContext context) {
    if (values.length < 2) return const SizedBox.shrink();
    final c = color ?? CockpitPalette.of(context).ok;
    return SizedBox(
      width: width,
      height: height,
      child: CustomPaint(
        painter: _SparklinePainter(values: values, color: c),
      ),
    );
  }
}

class _SparklinePainter extends CustomPainter {
  const _SparklinePainter({required this.values, required this.color});

  final List<double> values;
  final Color color;

  @override
  void paint(Canvas canvas, Size size) {
    final pts = _normalizePoints(
      values,
      size.width,
      size.height,
      padTop: 3,
      padBottom: 3,
    );
    final linePath = _smoothBezierPath(pts);
    final areaPath = Path.from(linePath)
      ..lineTo(pts.last.dx, size.height)
      ..lineTo(pts.first.dx, size.height)
      ..close();

    canvas.drawPath(
      areaPath,
      Paint()
        ..shader = LinearGradient(
          begin: Alignment.topCenter,
          end: Alignment.bottomCenter,
          colors: [color.withValues(alpha: .28), color.withValues(alpha: .02)],
        ).createShader(Offset.zero & size),
    );
    canvas.drawPath(
      linePath,
      Paint()
        ..color = color
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.9
        ..strokeCap = StrokeCap.round
        ..strokeJoin = StrokeJoin.round,
    );
  }

  @override
  bool shouldRepaint(covariant _SparklinePainter oldDelegate) =>
      oldDelegate.color != color || oldDelegate.values != values;
}

/// Circular progress ring gauge with centered bold score or percentage.
class CockpitRingGauge extends StatelessWidget {
  const CockpitRingGauge({
    super.key,
    required this.progress,
    required this.label,
    this.color,
    this.size = 46,
  });

  final double progress;
  final String label;
  final Color? color;
  final double size;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final c = color ?? p.ok;
    return SizedBox(
      width: size,
      height: size,
      child: Stack(
        alignment: Alignment.center,
        children: [
          CustomPaint(
            size: Size.square(size),
            painter: _RingGaugePainter(
              progress: progress.clamp(0.0, 1.0),
              color: c,
              trackColor: p.border,
            ),
          ),
          Text(
            label,
            style: Theme.of(context).textTheme.labelMedium?.copyWith(
              color: c,
              fontWeight: FontWeight.w800,
              fontSize: size * 0.27,
              fontFeatures: const [FontFeature.tabularFigures()],
            ),
          ),
        ],
      ),
    );
  }
}

class _RingGaugePainter extends CustomPainter {
  const _RingGaugePainter({
    required this.progress,
    required this.color,
    required this.trackColor,
  });

  final double progress;
  final Color color;
  final Color trackColor;

  @override
  void paint(Canvas canvas, Size size) {
    const stroke = 4.0;
    final center = Offset(size.width / 2, size.height / 2);
    final radius = (size.shortestSide - stroke) / 2;
    canvas.drawCircle(
      center,
      radius,
      Paint()
        ..color = trackColor
        ..style = PaintingStyle.stroke
        ..strokeWidth = stroke,
    );
    if (progress > 0) {
      canvas.drawArc(
        Rect.fromCircle(center: center, radius: radius),
        -math.pi / 2,
        2 * math.pi * progress,
        false,
        Paint()
          ..color = color
          ..style = PaintingStyle.stroke
          ..strokeWidth = stroke
          ..strokeCap = StrokeCap.round,
      );
    }
  }

  @override
  bool shouldRepaint(covariant _RingGaugePainter oldDelegate) =>
      oldDelegate.progress != progress ||
      oldDelegate.color != color ||
      oldDelegate.trackColor != trackColor;
}

/// Dual-series smooth Bezier area chart with horizontal grid lines & axis ticks.
class CockpitDualAreaChart extends StatelessWidget {
  const CockpitDualAreaChart({
    super.key,
    required this.primary,
    required this.secondary,
    required this.primaryColor,
    required this.secondaryColor,
    this.height = 128,
  });

  final List<double> primary;
  final List<double> secondary;
  final Color primaryColor;
  final Color secondaryColor;
  final double height;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    return SizedBox(
      width: double.infinity,
      height: height,
      child: CustomPaint(
        painter: _DualAreaChartPainter(
          primary: primary,
          secondary: secondary,
          primaryColor: primaryColor,
          secondaryColor: secondaryColor,
          gridColor: p.border,
          labelColor: p.muted,
        ),
      ),
    );
  }
}

class _DualAreaChartPainter extends CustomPainter {
  const _DualAreaChartPainter({
    required this.primary,
    required this.secondary,
    required this.primaryColor,
    required this.secondaryColor,
    required this.gridColor,
    required this.labelColor,
  });

  final List<double> primary;
  final List<double> secondary;
  final Color primaryColor;
  final Color secondaryColor;
  final Color gridColor;
  final Color labelColor;

  @override
  void paint(Canvas canvas, Size size) {
    const padL = 28.0;
    const padR = 8.0;
    const padT = 8.0;
    const padB = 10.0;
    final chartW = math.max(10.0, size.width - padL - padR);
    final chartH = math.max(10.0, size.height - padT - padB);

    final all = [...primary, ...secondary];
    var maxVal = 10.0;
    for (final v in all) {
      if (v > maxVal) maxVal = v;
    }
    maxVal = (maxVal / 5).ceil() * 5.0;

    final gridPaint = Paint()
      ..color = gridColor
      ..strokeWidth = 1;

    for (final step in const [0.0, 0.5, 1.0]) {
      final y = padT + (1 - step) * chartH;
      canvas.drawLine(Offset(padL, y), Offset(size.width - padR, y), gridPaint);
      _paintText(
        canvas,
        '${(maxVal * step).round()}',
        Offset(0, y - 6),
        width: padL - 5,
        align: TextAlign.right,
        color: labelColor,
      );
    }

    void drawSeries(List<double> series, Color color, {bool fill = true}) {
      if (series.length < 2) return;
      final pts = <Offset>[
        for (var i = 0; i < series.length; i++)
          Offset(
            padL + (i / (series.length - 1)) * chartW,
            padT + chartH - (series[i].clamp(0.0, maxVal) / maxVal) * chartH,
          ),
      ];
      final line = _smoothBezierPath(pts);
      if (fill) {
        final area = Path.from(line)
          ..lineTo(pts.last.dx, padT + chartH)
          ..lineTo(pts.first.dx, padT + chartH)
          ..close();
        canvas.drawPath(
          area,
          Paint()
            ..shader = LinearGradient(
              begin: Alignment.topCenter,
              end: Alignment.bottomCenter,
              colors: [
                color.withValues(alpha: .26),
                color.withValues(alpha: .01),
              ],
            ).createShader(Rect.fromLTWH(padL, padT, chartW, chartH)),
        );
      }
      canvas.drawPath(
        line,
        Paint()
          ..color = color
          ..style = PaintingStyle.stroke
          ..strokeWidth = 2.0
          ..strokeCap = StrokeCap.round,
      );
    }

    drawSeries(primary, primaryColor);
    drawSeries(secondary, secondaryColor, fill: false);
  }

  @override
  bool shouldRepaint(covariant _DualAreaChartPainter oldDelegate) =>
      oldDelegate.primary != primary ||
      oldDelegate.secondary != secondary ||
      oldDelegate.primaryColor != primaryColor ||
      oldDelegate.secondaryColor != secondaryColor ||
      oldDelegate.labelColor != labelColor ||
      oldDelegate.gridColor != gridColor;
}

/// 24-slot stacked Allow / Deny hit histogram for the Policy & ACL Studio right rail.
class CockpitStackedHitChart extends StatelessWidget {
  const CockpitStackedHitChart({
    super.key,
    required this.allowSeries,
    required this.denySeries,
    this.height = 112,
  });

  final List<double> allowSeries;
  final List<double> denySeries;
  final double height;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    return SizedBox(
      width: double.infinity,
      height: height,
      child: CustomPaint(
        painter: _StackedHitPainter(
          allow: allowSeries,
          deny: denySeries,
          allowColor: p.ok,
          denyColor: p.danger,
          gridColor: p.border,
          labelColor: p.muted,
        ),
      ),
    );
  }
}

class _StackedHitPainter extends CustomPainter {
  const _StackedHitPainter({
    required this.allow,
    required this.deny,
    required this.allowColor,
    required this.denyColor,
    required this.gridColor,
    required this.labelColor,
  });

  final List<double> allow;
  final List<double> deny;
  final Color allowColor;
  final Color denyColor;
  final Color gridColor;
  final Color labelColor;

  @override
  void paint(Canvas canvas, Size size) {
    const padB = 18.0;
    const padT = 6.0;
    final h = math.max(12.0, size.height - padT - padB);
    final n = allow.length;
    if (n == 0) return;

    var maxTotal = 1.0;
    for (var i = 0; i < n; i++) {
      final sum = allow[i] + (i < deny.length ? deny[i] : 0);
      if (sum > maxTotal) maxTotal = sum;
    }

    for (final s in const [0.0, 0.5, 1.0]) {
      final y = padT + (1 - s) * h;
      canvas.drawLine(
        Offset(0, y),
        Offset(size.width, y),
        Paint()..color = gridColor,
      );
    }

    final slotW = size.width / n;
    final barW = math.max(2.5, slotW * 0.62);
    for (var i = 0; i < n; i++) {
      final a = allow[i];
      final d = i < deny.length ? deny[i] : 0.0;
      final aH = (a / maxTotal) * h;
      final dH = (d / maxTotal) * h;
      final x = i * slotW + (slotW - barW) / 2;
      final baseY = padT + h;

      if (dH > 0.5) {
        canvas.drawRRect(
          RRect.fromRectAndRadius(
            Rect.fromLTWH(x, baseY - dH, barW, dH),
            const Radius.circular(2),
          ),
          Paint()..color = denyColor,
        );
      }
      if (aH > 0.5) {
        canvas.drawRRect(
          RRect.fromRectAndRadius(
            Rect.fromLTWH(x, baseY - dH - aH, barW, aH),
            const Radius.circular(2),
          ),
          Paint()..color = allowColor.withValues(alpha: .85),
        );
      }
    }

    const ticks = ['00:00', '06:00', '12:00', '18:00', '24:00'];
    for (var i = 0; i < ticks.length; i++) {
      final x = (i / (ticks.length - 1)) * (size.width - 32);
      _paintText(
        canvas,
        ticks[i],
        Offset(x, size.height - 13),
        width: 34,
        align: TextAlign.center,
        color: labelColor,
      );
    }
  }

  @override
  bool shouldRepaint(covariant _StackedHitPainter oldDelegate) =>
      oldDelegate.allow != allow || oldDelegate.deny != deny;
}

/// Multi-segment Donut Chart for protocol distribution.
class CockpitDonutChart extends StatelessWidget {
  const CockpitDonutChart({
    super.key,
    required this.segments,
    required this.centerValue,
    required this.centerLabel,
    this.size = 104,
  });

  final List<({double value, Color color})> segments;
  final String centerValue;
  final String centerLabel;
  final double size;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    return SizedBox(
      width: size,
      height: size,
      child: Stack(
        alignment: Alignment.center,
        children: [
          CustomPaint(
            size: Size.square(size),
            painter: _DonutPainter(segments: segments, trackColor: p.border),
          ),
          Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Text(
                centerValue,
                style: Theme.of(context).textTheme.titleSmall?.copyWith(
                  fontWeight: FontWeight.w800,
                  fontFeatures: const [FontFeature.tabularFigures()],
                ),
              ),
              Text(
                centerLabel,
                style: Theme.of(context).textTheme.bodySmall
                    ?.copyWith(fontSize: 10.5, color: p.muted),
              ),
            ],
          ),
        ],
      ),
    );
  }
}

class _DonutPainter extends CustomPainter {
  const _DonutPainter({required this.segments, required this.trackColor});

  final List<({double value, Color color})> segments;
  final Color trackColor;

  @override
  void paint(Canvas canvas, Size size) {
    const stroke = 11.0;
    final center = Offset(size.width / 2, size.height / 2);
    final radius = (size.shortestSide - stroke) / 2;
    canvas.drawCircle(
      center,
      radius,
      Paint()
        ..color = trackColor
        ..style = PaintingStyle.stroke
        ..strokeWidth = stroke,
    );
    var total = 0.0;
    for (final s in segments) {
      total += math.max(0, s.value);
    }
    if (total <= 0) return;

    var start = -math.pi / 2;
    const gap = 0.04;
    for (final seg in segments) {
      if (seg.value <= 0) continue;
      final sweep = math.max(0.02, (seg.value / total) * 2 * math.pi - gap);
      canvas.drawArc(
        Rect.fromCircle(center: center, radius: radius),
        start,
        sweep,
        false,
        Paint()
          ..color = seg.color
          ..style = PaintingStyle.stroke
          ..strokeWidth = stroke
          ..strokeCap = StrokeCap.butt,
      );
      start += sweep + gap;
    }
  }

  @override
  bool shouldRepaint(covariant _DonutPainter oldDelegate) =>
      oldDelegate.segments != segments;
}

List<Offset> _normalizePoints(
  List<double> values,
  double width,
  double height, {
  double padTop = 3,
  double padBottom = 3,
}) {
  var minV = values.first;
  var maxV = values.first;
  for (final v in values) {
    if (v < minV) minV = v;
    if (v > maxV) maxV = v;
  }
  final span = (maxV - minV).abs() < 1e-6 ? 1.0 : (maxV - minV);
  final innerH = math.max(4.0, height - padTop - padBottom);
  return [
    for (var i = 0; i < values.length; i++)
      Offset(
        (i / math.max(1, values.length - 1)) * width,
        padTop + innerH - ((values[i] - minV) / span) * innerH,
      ),
  ];
}

Path _smoothBezierPath(List<Offset> pts) {
  final path = Path()..moveTo(pts.first.dx, pts.first.dy);
  for (var i = 0; i < pts.length - 1; i++) {
    final p1 = pts[i];
    final p2 = pts[i + 1];
    final mx = (p1.dx + p2.dx) / 2;
    path.cubicTo(mx, p1.dy, mx, p2.dy, p2.dx, p2.dy);
  }
  return path;
}

void _paintText(
  Canvas canvas,
  String text,
  Offset offset, {
  required double width,
  required TextAlign align,
  required Color color,
}) {
  final tp = TextPainter(
    text: TextSpan(
      text: text,
      style: TextStyle(
        fontSize: 10,
        color: color,
        fontFeatures: const [FontFeature.tabularFigures()],
      ),
    ),
    textAlign: align,
    textDirection: TextDirection.ltr,
  )..layout(minWidth: width, maxWidth: width);
  tp.paint(canvas, offset);
}
