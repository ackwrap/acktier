import 'package:acktier_app/src/services/center.dart';
import 'package:acktier_app/src/services/node_backend.dart';
import 'package:acktier_app/src/ui/local_node_peers_view.dart';
import 'package:acktier_app/src/ui/mobile_node_tabs.dart';
import 'package:acktier_app/src/ui/theme.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

class _Desktop extends LocalNodeBackend {
  final Json report;
  _Desktop(this.report);
  @override
  Future<Json> status() async => report;
  @override
  Future<void> setIcmpSimulation(Json settings) async {
    report['icmpSimulation'] = settings;
  }
}

class _Mobile implements MobileNodeBackend {
  final Json report;
  _Mobile(this.report);
  @override
  Future<Json?> invokeStatus(String command, [Object? arguments]) async =>
      report;
  @override
  Future<MobileNodeReply> rpc(String action, [Json payload = const {}]) async {
    expect(action, 'setICMPSimulation');
    report['icmpSimulation'] = payload['icmpSimulation'];
    return (status: report, data: null);
  }
}

void main() {
  for (final mobile in [false, true]) {
    testWidgets('system ping range, validation and disable on mobile=$mobile', (
      tester,
    ) async {
      await tester.binding.setSurfaceSize(
        mobile ? const Size(380, 840) : const Size(1180, 900),
      );
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final report = <String, dynamic>{
        'networkAuthorized': true,
        'state': 'Running',
        'peers': <Json>[],
        'icmpSimulation': {'enabled': false, 'minMs': 15, 'maxMs': 25},
      };
      var refreshes = 0;
      final desktop = _Desktop(report);
      final bridge = _Mobile(report);
      await tester.pumpWidget(
        MaterialApp(
          theme: ackTierTheme(
            Brightness.light,
            platform: mobile ? TargetPlatform.android : TargetPlatform.windows,
          ),
          home: Scaffold(
            body: StatefulBuilder(
              builder: (context, setState) {
                void refresh() => setState(() {
                  refreshes++;
                });
                return mobile
                    ? MobilePeersTab(
                        authorized: true,
                        nodeStatus: report,
                        bridge: bridge,
                        onRefresh: refresh,
                      )
                    : LocalNodePeersTab(
                        status: report,
                        mesh: const {},
                        client: desktop,
                        onRefresh: refresh,
                      );
              },
            ),
          ),
        ),
      );
      final open = find.byKey(const ValueKey('icmp-simulation'));
      await tester.ensureVisible(open);
      await tester.tap(open);
      await tester.pumpAndSettle();
      expect(
        find.textContaining('public IPs via an exit node'),
        findsOneWidget,
      );
      expect(
        find.textContaining('Pings to mesh and subnet IPs use the real path'),
        findsOneWidget,
      );
      await tester.tap(find.byType(Switch));
      await tester.pumpAndSettle();
      final inputs = find.descendant(
        of: find.byType(AlertDialog),
        matching: find.byType(TextField),
      );
      await tester.enterText(inputs.first, '40');
      await tester.tap(find.text('Apply'));
      await tester.pumpAndSettle();
      expect(find.textContaining('60000'), findsOneWidget);
      expect(refreshes, 0);
      await tester.enterText(inputs.last, '49');
      await tester.tap(find.text('Apply'));
      await tester.pumpAndSettle();
      expect(report['icmpSimulation'], {
        'enabled': true,
        'minMs': 40,
        'maxMs': 49,
      });
      expect(refreshes, 1);
      expect(find.textContaining('40–49 ms'), findsOneWidget);
      await tester.ensureVisible(open);
      await tester.tap(open);
      await tester.pumpAndSettle();
      await tester.tap(find.byType(Switch));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Apply'));
      await tester.pumpAndSettle();
      expect(report['icmpSimulation'], {
        'enabled': false,
        'minMs': 40,
        'maxMs': 49,
      });
      expect(refreshes, 2);
    });
  }
}
