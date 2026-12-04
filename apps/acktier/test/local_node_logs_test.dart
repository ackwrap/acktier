import 'package:acktier_app/src/ui/local_node_logs_view.dart';
import 'package:acktier_app/src/ui/theme.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

void main() {
  testWidgets('desktop log tools stay fixed while scrolling older entries', (
    tester,
  ) async {
    addTearDown(() => tester.binding.setSurfaceSize(null));
    for (final size in [const Size(1280, 720), const Size(390, 590)]) {
      await tester.binding.setSurfaceSize(size);
      await tester.pumpWidget(
        MaterialApp(
          theme: ackTierTheme(Brightness.light, platform: TargetPlatform.linux),
          home: Scaffold(
            body: LocalNodeLogsTab(
              key: ValueKey(size),
              entries: [
                for (var i = 0; i < 200; i++)
                  (
                    time: '12:00:00',
                    level: 'INFO',
                    tag: 'core',
                    message: 'Log $i',
                  ),
              ],
              paused: false,
              onTogglePause: () {},
              onClear: () {},
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      final tools = [
        find.text('All'),
        find.byType(TextFormField),
        find.text('Pause'),
        find.text('Copy'),
        find.text('Clear'),
      ];
      final positions = tools.map(tester.getRect).toList();
      final list = find.byType(ListView);
      final scrollable = find
          .descendant(of: list, matching: find.byType(Scrollable))
          .first;
      await tester.drag(list, const Offset(0, -250));
      await tester.pumpAndSettle();

      expect(
        tester.state<ScrollableState>(scrollable).position.pixels,
        greaterThan(0),
      );
      expect(tools.map(tester.getRect), positions);
      expect(tester.takeException(), isNull);
    }
  });
}
