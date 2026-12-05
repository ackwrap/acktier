import 'package:acktier_app/acktier.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

void main() {
  testWidgets('desktop overview puts activity ahead of the network map', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1280, 900));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    await tester.pumpWidget(
      MaterialApp(
        theme: ackTierTheme(Brightness.light, platform: TargetPlatform.windows),
        home: Scaffold(
          body: LocalNodeOverview(
            status: const {
              'state': 'Running',
              'networkAuthorized': true,
              'selfName': 'test-desktop',
              'ipv4': '192.0.2.1',
              'peers': <Json>[],
            },
            rxSeries: const [],
            txSeries: const [],
            events: const [],
            busy: false,
            apiUrl: '',
            onRefresh: () {},
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    final summary = find.text('Network overview');
    final quality = find.text('Link quality');
    final events = find.text('Recent events');
    final topology = find.byKey(const ValueKey('mesh-topology-panel'));
    expect(find.text('Local live traffic'), findsNothing);
    expect(
      tester.getTopLeft(summary).dy,
      lessThan(tester.getTopLeft(quality).dy),
    );
    expect(
      tester.getTopLeft(quality).dy,
      lessThan(tester.getTopLeft(topology).dy),
    );
    expect(
      tester.getTopLeft(events).dy,
      lessThan(tester.getTopLeft(topology).dy),
    );
    expect(tester.takeException(), isNull);
  });
}
