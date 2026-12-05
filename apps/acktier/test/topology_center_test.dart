import 'package:acktier_app/src/services/center.dart';
import 'package:acktier_app/src/ui/local_node_overview.dart';
import 'package:acktier_app/src/ui/theme.dart';
import 'package:acktier_app/src/ui/topology_preview.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

void main() {
  const authority = 'center.example.test:15662';
  for (final platform in [TargetPlatform.windows, TargetPlatform.android]) {
    testWidgets('embedded center uses one label and RTT on $platform', (
      tester,
    ) async {
      tester.view.physicalSize = Size(
        platform == TargetPlatform.windows ? 1200 : 390,
        900,
      );
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      Future<void> render({required bool direct}) async {
        final status = <String, dynamic>{
          'state': 'Running',
          'networkAuthorized': true,
          'selfNodeKey': 'local',
          'selfName': 'Router',
          'serverUrl': 'https://$authority',
          'relayConnected': true,
          'centerRelayRttMs': 5.1,
          'centerNodeKey': 'nodekey:public-center',
          'peers': [
            {
              'nodeKey': 'short-center',
              'nodePublicKey': 'nodekey:public-center',
              'name': 'Datacenter',
              'ipv4': '10.198.34.28',
              'online': true,
              if (direct) 'activePath': 'direct-tcp',
              if (direct) 'rttMillis': 6.0,
            },
          ],
        };
        final Json? topology = localNodeTopology(status);
        await tester.pumpWidget(
          MaterialApp(
            theme: ackTierTheme(Brightness.light, platform: platform),
            locale: const Locale('en'),
            localizationsDelegates: GlobalMaterialLocalizations.delegates,
            supportedLocales: const [Locale('en')],
            home: Scaffold(
              body: SingleChildScrollView(
                child: TopologyPreview(
                  topology,
                  desktopCenter: localTopologyCenter(status),
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
      }

      final centerLabel = find.byWidgetPredicate(
        (widget) =>
            widget is Semantics &&
            (widget.properties.label?.contains('Datacenter · $authority') ??
                false),
      );
      await render(direct: true);
      if (platform == TargetPlatform.windows) {
        final canvas = find.byKey(const ValueKey('mesh-topology-canvas'));
        expect(
          find.descendant(of: canvas, matching: find.text(authority)),
          findsOneWidget,
        );
        expect(
          find.descendant(of: canvas, matching: find.text('TCP · 6.0 ms')),
          findsOneWidget,
        );
        expect(
          find.descendant(of: canvas, matching: find.textContaining('5.1 ms')),
          findsNothing,
        );
        await render(direct: false);
        expect(
          find.descendant(of: canvas, matching: find.textContaining('5.1 ms')),
          findsOneWidget,
        );
      } else {
        final graphLabel = find.byWidgetPredicate(
          (widget) =>
              widget is Semantics &&
              (widget.properties.label?.contains(
                    'Datacenter · 10.198.34.28 · $authority',
                  ) ??
                  false),
        );
        expect(graphLabel, findsOneWidget);
        String label() =>
            tester.widget<Semantics>(graphLabel).properties.label!;
        expect(label(), contains('TCP · 6.0 ms'));
        expect(label(), isNot(contains('5.1 ms')));
        await render(direct: false);
        expect(label(), contains('5.1 ms'));
        expect(label(), isNot(contains('6.0 ms')));
      }
      expect(centerLabel, findsNothing);
      expect(tester.takeException(), isNull);
    });
  }
}
