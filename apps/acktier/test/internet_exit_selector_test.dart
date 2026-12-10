import 'package:acktier_app/acktier.dart';
import 'package:acktier_app/src/ui/internet_exit_selector.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

class _ChoiceBackend extends LocalNodeBackend {
  String selected = '';
  bool reject = false;
  final writes = <(String, String?, String)>[];

  @override
  Future<Json> status() async => {};

  @override
  Future<Json> internetExits(
    String target, {
    String? id,
    String? expected,
  }) async {
    if (id != null) {
      writes.add((target, expected, id));
      if (reject || expected != selected) throw StateError('not confirmed');
      selected = id;
    }
    return {
      'enabled': true,
      'selected': selected,
      'choices': [
        {'id': 'direct', 'kind': 'direct', 'name': 'Direct'},
        {'id': 'feed:01', 'kind': 'node', 'name': 'Tokyo 01', 'port': '20011'},
        {'id': 'custom:office', 'kind': 'custom', 'name': 'Office'},
      ],
    };
  }
}

void main() {
  testWidgets(
    'editing a choice waits for Apply and an authenticated acknowledgement',
    (tester) async {
      final backend = _ChoiceBackend();
      final key = GlobalKey<InternetExitSelectorState>();
      await tester.pumpWidget(
        MaterialApp(
          theme: ackTierTheme(Brightness.light, platform: TargetPlatform.linux),
          home: Scaffold(
            body: InternetExitSelector(
              key: key,
              target: 'exit-key',
              backend: backend,
              busy: false,
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      final trigger = find.text('Follow exit default');
      expect(
        tester
            .getSize(
              find.ancestor(of: trigger, matching: find.byType(InputDecorator)),
            )
            .height,
        closeTo(34, 2),
      );
      await tester.tap(trigger);
      await tester.pumpAndSettle();
      expect(find.textContaining('Tokyo 01').last, findsOneWidget);
      await tester.tap(find.textContaining('Office').last);
      await tester.pumpAndSettle();
      expect(backend.writes, isEmpty);
      backend.reject = true;
      expect(await key.currentState!.apply(), isFalse);
      await tester.pump();
      expect(backend.selected, isEmpty);
      expect(find.text('Exit selection was not confirmed'), findsOneWidget);
      backend.reject = false;
      expect(await key.currentState!.apply(), isTrue);
      expect(backend.writes.last, ('exit-key', '', 'custom:office'));
      expect(backend.selected, 'custom:office');
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );
}
