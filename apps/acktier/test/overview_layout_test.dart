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
              'controlMapPath': 'relay',
              'controlViaRelay': 'cn2rak',
              'relayConnected': true,
              'centerRelayRttMs': 3,
              'peers': <Json>[],
            },
            rxSeries: const [],
            txSeries: const [],
            events: const [],
            busy: false,
            apiUrl: '',
            onRefresh: () {},
            onChangeExitProtection: (_, {expectedExitNode}) async {},
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    final summary = find.text('Network overview');
    expect(find.text('NetMap via cn2rak'), findsOneWidget);
    expect(find.text('NetMap: direct'), findsNothing);
    expect(find.textContaining('Link quality'), findsNothing);
    expect(find.text('Center relay RTT'), findsOneWidget);
    final exit = find.text('Global exit & link settings');
    final events = find.text('Recent events');
    final exitCard = find.ancestor(of: exit, matching: find.byType(Card)).first;
    final eventsCard = find
        .ancestor(of: events, matching: find.byType(Card))
        .first;
    expect(tester.getTopLeft(exitCard).dy, tester.getTopLeft(eventsCard).dy);
    expect(
      tester.getTopRight(exitCard).dx,
      lessThan(tester.getTopLeft(eventsCard).dx),
    );
    final topology = find.byKey(const ValueKey('mesh-topology-panel'));
    expect(find.text('Local live traffic'), findsNothing);
    expect(
      tester.getTopLeft(summary).dy,
      lessThan(tester.getTopLeft(events).dy),
    );
    expect(
      tester.getTopLeft(events).dy,
      lessThan(tester.getTopLeft(topology).dy),
    );
    expect(tester.takeException(), isNull);
  });
}
