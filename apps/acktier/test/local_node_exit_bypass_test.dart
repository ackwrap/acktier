import 'package:acktier_app/src/ui/cockpit_widgets.dart';
import 'package:acktier_app/src/ui/local_node_overview.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

void main() {
  for (final width in [1024.0, 1360.0]) {
    testWidgets(
      'exit defaults to LAN and edits explicit destinations at $width',
      (tester) async {
        await tester.binding.setSurfaceSize(Size(width, 920));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        final updates = <(bool, List<String>?)>[];
        final status = <String, dynamic>{
          'state': 'Running',
          'networkAuthorized': true,
          'ipv4': '10.77.77.1',
          'exitNode': 'yecao-hk',
          'allowLanAccess': true,
          'peers': [
            {
              'name': 'yecao-hk',
              'ipv4': '10.77.77.2',
              'online': true,
              'approvedRoutes': ['0.0.0.0/0'],
            },
          ],
        };
        Future<void> pump() async {
          await tester.pumpWidget(
            MaterialApp(
              home: Scaffold(
                body: LocalNodeOverview(
                  status: {...status},
                  rxSeries: const [],
                  txSeries: const [],
                  events: const [],
                  busy: false,
                  apiUrl: 'unix:///run/acktier/acktierd.sock',
                  onRefresh: () {},
                  onApplyExitNode: (_, allowLan, bypass) async {
                    updates.add((allowLan, bypass));
                  },
                  onStartDaemon: () {},
                  onOpenLogs: () {},
                ),
              ),
            ),
          );
          await tester.pumpAndSettle();
        }

        await pump();
        final apply = find.text('Apply');
        expect(tester.widget<Checkbox>(find.byType(Checkbox)).value, isTrue);
        await tester.tap(apply);
        await tester.pumpAndSettle();
        expect(updates.single, (true, null));

        // Open direct-bypass management dialog and add multiple IP/CIDR entries.
        await tester.tap(find.text('Edit'));
        await tester.pumpAndSettle();
        final dialogInput = find.descendant(
          of: find.byType(AlertDialog),
          matching: find.byType(TextField),
        );
        await tester.enterText(dialogInput, '192.168.100.113, 172.16.9.0/24');
        await tester.tap(find.text('Add'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Save & apply'));
        await tester.pumpAndSettle();
        expect(updates.last.$1, isTrue);
        expect(updates.last.$2, ['192.168.100.113', '172.16.9.0/24']);

        status['exitBypass'] = ['192.168.100.113/32', '172.16.9.0/24'];
        await pump();
        await tester.tap(find.text('Edit'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Clear all'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Save & apply'));
        await tester.pumpAndSettle();
        expect(updates.last.$1, isTrue);
        expect(updates.last.$2, isEmpty);
      },
    );
  }

  testWidgets(
    'selecting an exit shows the local and remote hops above topology',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1180, 920));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final updates = <(String, String)>[];
      await tester.pumpWidget(
        MaterialApp(
          theme: ThemeData(platform: TargetPlatform.linux),
          home: Scaffold(
            body: LocalNodeOverview(
              status: {
                'state': 'Running',
                'networkAuthorized': true,
                'selfName': 'edge-a',
                'activeProtocols': {'anytls': '4180', 'udp': '4181'},
                'peers': [
                  {
                    'name': 'transit-b',
                    'nodePublicKey': 'nodekey:b',
                    'ipv4': '10.77.77.2',
                    'online': true,
                    'activePath': 'direct-anytls',
                    'peerTransport': 'anytls',
                    'approvedRoutes': ['0.0.0.0/0'],
                  },
                  {
                    'name': 'exit-c',
                    'nodePublicKey': 'nodekey:c',
                    'ipv4': '10.77.77.3',
                    'online': true,
                    'activePath': 'peer-relay',
                    'meshHops': 'transit-b -> exit-c',
                    'peerTransport': 'first',
                    'approvedRoutes': ['0.0.0.0/0'],
                  },
                ],
              },
              rxSeries: const [],
              txSeries: const [],
              events: const [],
              busy: false,
              apiUrl: 'unix:///run/acktier/acktierd.sock',
              onRefresh: () {},
              onApplyExitNode: (_, _, _) async {},
              onPeerTransport: (peer, protocol) async =>
                  updates.add((peer, protocol)),
              onStartDaemon: () {},
              onOpenLogs: () {},
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      final card = find.byKey(const ValueKey('exit-link-settings'));
      final topology = find.byKey(const ValueKey('mesh-topology-panel'));
      final exitSelect = find.byType(CockpitSelectField<String>);
      Future<void> chooseExit(String value) async {
        await tester.ensureVisible(exitSelect);
        await tester.pumpAndSettle();
        await tester.tap(exitSelect);
        await tester.pumpAndSettle();
        final label = value.isEmpty ? 'Direct / Off' : value;
        final option = find
            .descendant(
              of: find.byType(MenuItemButton),
              matching: find.textContaining(label),
            )
            .hitTestable();
        await tester.tap(option.last);
        await tester.pumpAndSettle();
      }

      expect(card, findsNothing);
      await chooseExit('transit-b');
      Finder hop(String path) =>
          find.descendant(of: card, matching: find.text(path));
      expect(hop('edge-a → transit-b'), findsOneWidget);
      expect(hop('transit-b → exit-c'), findsNothing);
      await chooseExit('exit-c');
      expect(hop('edge-a → transit-b'), findsOneWidget);
      expect(hop('transit-b → exit-c'), findsOneWidget);
      expect(find.text('Set on transit-b and exit-c.'), findsOneWidget);
      expect(
        tester.getRect(card).bottom,
        lessThan(tester.getRect(topology).top),
      );
      final lock = find.descendant(
        of: card,
        matching: find.byKey(const ValueKey('peer-transport')),
      );
      expect(tester.widget<DropdownButton<String>>(lock).value, 'anytls');
      await tester.ensureVisible(lock);
      await tester.pumpAndSettle();
      await tester.tap(lock);
      await tester.pumpAndSettle();
      await tester.tap(find.text('UDP').last);
      await tester.pumpAndSettle();
      expect(updates, [('nodekey:b', 'udp')]);
      await chooseExit('');
      expect(card, findsNothing);
    },
  );
}
