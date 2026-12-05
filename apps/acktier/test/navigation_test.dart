import 'package:acktier_app/src/ui/navigation.dart';
import 'package:acktier_app/src/ui/theme.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

void main() {
  testWidgets('desktop tabs support keyboard navigation', (tester) async {
    await tester.pumpWidget(
      MaterialApp(
        theme: ackTierTheme(Brightness.light, platform: TargetPlatform.windows),
        home: const AdaptiveNavigation(
          title: 'AckTier',
          showAppearance: false,
          nodeWorkbench: true,
          destinations: [
            AppDestination('Overview', Icons.home, Text('Overview content')),
            AppDestination('Nodes', Icons.devices, Text('Nodes content')),
          ],
        ),
      ),
    );
    await tester.sendKeyEvent(LogicalKeyboardKey.tab);
    await tester.sendKeyEvent(LogicalKeyboardKey.tab);
    await tester.sendKeyEvent(LogicalKeyboardKey.enter);
    await tester.pumpAndSettle();
    expect(find.text('Nodes content'), findsOneWidget);
  });

  testWidgets('desktop IP does not shift the navigation from its usual place', (
    tester,
  ) async {
    addTearDown(() => tester.binding.setSurfaceSize(null));
    await tester.binding.setSurfaceSize(const Size(1280, 720));

    Future<void> show(String? host) async {
      await tester.pumpWidget(
        MaterialApp(
          theme: ackTierTheme(Brightness.light, platform: TargetPlatform.linux),
          home: AdaptiveNavigation(
            title: 'AckTier Node',
            connectionLabel: 'IP',
            connectedHost: host,
            actions: [
              IconButton(
                tooltip: 'Refresh',
                onPressed: () {},
                icon: const Icon(Icons.refresh),
              ),
            ],
            destinations: const [
              AppDestination('Overview', Icons.dashboard, SizedBox.shrink()),
              AppDestination('Nodes', Icons.devices, SizedBox.shrink()),
              AppDestination('Config', Icons.settings, SizedBox.shrink()),
            ],
          ),
        ),
      );
      await tester.pumpAndSettle();
    }

    final overview = find.text('Overview');
    final refresh = find.byTooltip('Refresh');
    for (final width in [1280.0, 1440.0]) {
      await tester.binding.setSurfaceSize(Size(width, 720));
      await show(null);
      final tabPosition = tester.getTopLeft(overview);
      final actionPosition = tester.getTopLeft(refresh);

      for (final address in [
        '10.0.0.1',
        '2001:db8:1234:5678:abcd:ef01:2345:6789',
      ]) {
        await show(address);
        final status = find.byTooltip('IP · $address');
        expect(status, findsOneWidget);
        expect(tester.getRect(status).right, lessThan(tabPosition.dx));
        expect(tester.getTopLeft(overview), tabPosition);
        expect(tester.getTopLeft(refresh), actionPosition);
      }
    }
    expect(tester.takeException(), isNull);
  });
}
