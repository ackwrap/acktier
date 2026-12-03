import 'package:acktier_app/main.dart';
import 'package:acktier_app/src/services/center.dart';
import 'package:acktier_app/src/ui/center_pages.dart';
import 'package:acktier_app/src/ui/connection.dart';
import 'package:acktier_app/src/ui/theme.dart';
import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';

class _CenterFixture extends CenterClient {
  _CenterFixture() : super(Uri.parse('http://127.0.0.1:1'), language: 'en');

  @override
  Future<Object?> call(
    String method,
    String path, {
    Json? body,
    Map<String, String>? query,
  }) async => switch (path) {
    '/overview' => {
      'counts': {'members': 1},
      'topology': {
        'nodes': [
          {'key': 'a', 'name': 'edge', 'online': true, 'ip': '10.77.0.2'},
          {'key': 'b', 'name': 'build', 'online': false, 'ip': '10.77.0.3'},
        ],
        'links': [
          {'a': 'a', 'b': 'b', 'proto': 'hy2', 'rttMs': 41.2},
        ],
      },
    },
    '/requests' => {'items': <Json>[], 'total': 0},
    '/nodes' => {
      'items': [
        {
          'nodeKey': 'nodekey:test-fixture',
          'status': 'member',
          'name': 'desktop-fixture',
        },
      ],
      'total': 1,
    },
    _ => throw StateError('Unexpected route: $path'),
  };
}

void main() {
  testWidgets(
    'sign-in form keeps input and validation after resizing',
    (tester) async {
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.binding.setSurfaceSize(const Size(1100, 700));
      await tester.pumpWidget(const AckTierApp(home: CenterConnection()));
      await tester.pumpAndSettle();

      final url = find.byType(TextFormField).first;
      await tester.enterText(url, 'https://mesh.example.test');
      await tester.binding.setSurfaceSize(const Size(320, 570));
      await tester.pumpAndSettle();
      expect(find.text('https://mesh.example.test'), findsOneWidget);
      final submit = find.widgetWithText(FilledButton, 'Sign in');
      await tester.ensureVisible(submit);
      await tester.tap(submit);
      await tester.pumpAndSettle();
      expect(find.text('This field is required.'), findsOneWidget);
      expect(tester.takeException(), isNull);
    },
    variant: const TargetPlatformVariant({
      TargetPlatform.android,
      TargetPlatform.windows,
    }),
  );

  testWidgets('managed pages work at mobile and desktop widths', (
    tester,
  ) async {
    final center = _CenterFixture();
    addTearDown(center.close);
    addTearDown(() => tester.binding.setSurfaceSize(null));
    await tester.binding.setSurfaceSize(const Size(390, 780));
    await tester.pumpWidget(
      MaterialApp(
        home: CenterConsole(
          client: center,
          session: const CenterSession(true, SigningMode.managed),
          signOut: () {},
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.byType(NavigationBar), findsOneWidget);
    expect(
      find.byWidgetPredicate(
        (widget) =>
            widget is Semantics &&
            widget.properties.label == 'edge: Online, build: Offline',
      ),
      findsOneWidget,
    );
    await tester.tap(find.text('Devices'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Registered devices'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('desktop-fixture'));
    await tester.pumpAndSettle();
    expect(find.text('Remove in new draft'), findsOneWidget);

    await tester.binding.setSurfaceSize(const Size(1100, 800));
    await tester.pumpAndSettle();
    expect(find.byType(NavigationBar), findsNothing);
    expect(
      tester.getCenter(find.text('Devices')).dy,
      tester.getCenter(find.text('Audit')).dy,
    );
    expect(find.text('desktop-fixture'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('trusted center shows only observer destinations', (
    tester,
  ) async {
    final center = _CenterFixture();
    addTearDown(center.close);
    await tester.pumpWidget(
      MaterialApp(
        home: CenterConsole(
          client: center,
          session: const CenterSession(true, SigningMode.observer),
          signOut: () {},
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('Read-only center'), findsOneWidget);
    expect(find.text('Active signed policy'), findsOneWidget);
    expect(find.text('Audit'), findsOneWidget);
    expect(find.text('Trust document'), findsNothing);
    expect(find.text('Devices'), findsNothing);
    expect(find.text('Enrollment'), findsNothing);
    expect(find.text('Policy'), findsNothing);
  });

  testWidgets('desktop topology selects a node and inspects reported links', (
    tester,
  ) async {
    final center = _CenterFixture();
    addTearDown(center.close);
    addTearDown(() => tester.binding.setSurfaceSize(null));
    await tester.binding.setSurfaceSize(const Size(1360, 820));
    await tester.pumpWidget(
      MaterialApp(
        theme: ackTierTheme(Brightness.light, platform: TargetPlatform.windows),
        home: CenterConsole(
          client: center,
          session: const CenterSession(true, SigningMode.managed),
          signOut: () {},
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('Node details'), findsOneWidget);
    expect(find.widgetWithText(SelectableText, '10.77.0.2'), findsOneWidget);

    await tester.tap(find.widgetWithText(ListTile, 'build'));
    await tester.pumpAndSettle();
    expect(find.widgetWithText(SelectableText, '10.77.0.3'), findsOneWidget);
    await tester.tap(find.text('View links'));
    await tester.pumpAndSettle();
    expect(find.text('HY2 · 41.2 ms'), findsOneWidget);
    await tester.tap(find.text('Close'));
    await tester.pumpAndSettle();

    await tester.tap(find.text('Offline 1'));
    await tester.pumpAndSettle();
    expect(find.widgetWithText(ListTile, 'edge'), findsNothing);
    expect(find.widgetWithText(ListTile, 'build'), findsOneWidget);
    await tester.tap(find.text('All nodes (2)'));
    await tester.pumpAndSettle();
    await tester.enterText(find.byType(TextField), '10.77.0.2');
    await tester.pumpAndSettle();
    final match = find.descendant(
      of: find.byType(AlertDialog),
      matching: find.widgetWithText(ListTile, 'edge'),
    );
    await tester.tap(match);
    await tester.pumpAndSettle();
    expect(find.widgetWithText(SelectableText, '10.77.0.2'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });
}
