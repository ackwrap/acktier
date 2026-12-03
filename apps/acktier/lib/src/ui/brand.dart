import 'package:material_ui/material_ui.dart';

class BrandMark extends StatelessWidget {
  const BrandMark({super.key, this.size = 28});

  final double size;

  @override
  Widget build(BuildContext context) => SizedBox(
    width: size,
    height: size,
    child: CustomPaint(
      painter: _AckTierRibbonPainter(
        dark: Theme.of(context).brightness == Brightness.dark,
      ),
    ),
  );
}

class _AckTierRibbonPainter extends CustomPainter {
  const _AckTierRibbonPainter({required this.dark});

  final bool dark;

  @override
  void paint(Canvas canvas, Size size) {
    final s = size.width / 64.0;
    canvas.save();
    canvas.scale(s, s);

    // Sculpted 3-tier folded-ribbon "A" matching web/shared/public/acktier-icon.svg
    final leftLeg = Path()
      ..moveTo(32, 6)
      ..lineTo(10, 56)
      ..lineTo(22.5, 56)
      ..lineTo(35.5, 24.5)
      ..close();

    final rightLeg = Path()
      ..moveTo(32, 6)
      ..lineTo(54, 56)
      ..lineTo(41.5, 56)
      ..lineTo(28.5, 24.5)
      ..close();

    final innerBar = Path()
      ..moveTo(22.5, 43)
      ..lineTo(32, 34)
      ..lineTo(41.5, 43)
      ..lineTo(36.5, 51)
      ..lineTo(32, 46.5)
      ..lineTo(27.5, 51)
      ..close();

    final leftPaint = Paint()
      ..shader = LinearGradient(
        begin: Alignment.topCenter,
        end: Alignment.bottomLeft,
        colors: dark
            ? const [Color(0xFF34D399), Color(0xFF14B8A6)]
            : const [Color(0xFF2DD4BF), Color(0xFF0F766E)],
      ).createShader(const Rect.fromLTWH(8, 6, 30, 52));

    final rightPaint = Paint()
      ..shader = LinearGradient(
        begin: Alignment.topLeft,
        end: Alignment.bottomRight,
        colors: dark
            ? const [Color(0xFF38BDF8), Color(0xFF6366F1)]
            : const [Color(0xFF1D8FB0), Color(0xFF375AB2)],
      ).createShader(const Rect.fromLTWH(26, 6, 30, 52));

    final innerPaint = Paint()
      ..shader = LinearGradient(
        begin: Alignment.topCenter,
        end: Alignment.bottomCenter,
        colors: dark
            ? const [Color(0xFF5EEAD4), Color(0xFF38BDF8)]
            : const [Color(0xFF14B8A6), Color(0xFF2563EB)],
      ).createShader(const Rect.fromLTWH(20, 34, 24, 18));

    canvas.drawPath(leftLeg, leftPaint);
    canvas.drawPath(rightLeg, rightPaint);
    canvas.drawPath(innerBar, innerPaint);

    // Subtle crisp apex highlight
    final apex = Path()
      ..moveTo(32, 6)
      ..lineTo(27.5, 17)
      ..lineTo(32, 20.5)
      ..lineTo(36.5, 17)
      ..close();
    canvas.drawPath(
      apex,
      Paint()..color = Colors.white.withValues(alpha: dark ? .24 : .28),
    );

    canvas.restore();
  }

  @override
  bool shouldRepaint(covariant _AckTierRibbonPainter oldDelegate) =>
      oldDelegate.dark != dark;
}

class BrandLockup extends StatelessWidget {
  const BrandLockup({super.key, this.markSize = 28});

  final double markSize;

  @override
  Widget build(BuildContext context) => Row(
    mainAxisSize: MainAxisSize.min,
    spacing: 9,
    children: [
      BrandMark(size: markSize),
      Text(
        'AckTier',
        style: Theme.of(context).textTheme.titleLarge?.copyWith(
          fontSize: markSize * 0.64,
          fontWeight: FontWeight.w800,
          letterSpacing: -0.4,
        ),
      ),
    ],
  );
}
