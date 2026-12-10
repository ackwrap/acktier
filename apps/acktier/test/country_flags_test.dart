import 'dart:ui' as ui;

import 'package:acktier_app/src/ui/country_flags.dart';
import 'package:flutter/painting.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUpAll(loadDesktopCountryFlags);

  test('only regional indicator pairs use the bundled font', () {
    const label = 'sub2proxy · 🇺🇸美国🇯🇵🇭🇰 · 🚀 · 🇺 · 20018';
    final span = countryFlagText(label);
    expect(span.toPlainText(), label);
    final flagged = span.children!.whereType<TextSpan>().where(
      (run) => run.style?.fontFamily != null,
    );
    expect(flagged.map((run) => run.text), ['🇺🇸', '🇯🇵', '🇭🇰']);
    expect(countryFlagText('跟随默认').text, '跟随默认');
  });

  test('Flutter paints the bundled US flag in color', () async {
    final painter = TextPainter(
      text: TextSpan(
        style: const TextStyle(fontSize: 64, color: Color(0xff000000)),
        children: [countryFlagText('🇺🇸')],
      ),
      textDirection: TextDirection.ltr,
    )..layout();
    final recorder = ui.PictureRecorder();
    painter.paint(Canvas(recorder), Offset.zero);
    final picture = recorder.endRecording();
    final image = await picture.toImage(
      painter.width.ceil(),
      painter.height.ceil(),
    );
    final pixels = (await image.toByteData(
      format: ui.ImageByteFormat.rawRgba,
    ))!;
    var red = 0;
    var blue = 0;
    for (var i = 0; i < pixels.lengthInBytes; i += 4) {
      if (pixels.getUint8(i + 3) < 200) continue;
      final r = pixels.getUint8(i);
      final g = pixels.getUint8(i + 1);
      final b = pixels.getUint8(i + 2);
      if (r > g + 30 && r > b + 30) red++;
      if (b > r + 20 && b > g + 10) blue++;
    }
    image.dispose();
    picture.dispose();
    painter.dispose();
    expect(red, greaterThan(20), reason: 'expected red stripes');
    expect(blue, greaterThan(20), reason: 'expected the blue canton');
  });
}
