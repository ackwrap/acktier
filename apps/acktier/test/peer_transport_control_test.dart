import 'package:acktier_app/src/services/local_node.dart';
import 'package:acktier_app/src/ui/local_node_overview.dart';
import 'package:acktier_app/src/ui/local_node_peers_view.dart';
import 'package:acktier_app/src/ui/peer_relay_control.dart';
import 'package:acktier_app/src/ui/peer_transport_control.dart';
import 'package:acktier_app/src/ui/theme.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

void main() {
  testWidgets('relay dialog lists protocols and selects an available relay', (
    tester,
  ) async {
    (String, String)? selection;
    (String, String)? transportSelection;
    final report = ValueNotifier<Map<String, Object?>>(const {
      'nodePublicKey': 'target-key',
      'name': 'Target',
      'peerRelay': 'auto',
      'pathHops': [
        {
          'from': 'Local',
          'to': 'Relay',
          'toKey': 'relay-key',
          'protocol': 'udp',
        },
        {'from': 'Relay', 'to': 'Later hop', 'protocol': 'hy2'},
        {'from': 'Later hop', 'to': 'Target', 'protocol': 'anytls'},
      ],
    });
    addTearDown(report.dispose);
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: ValueListenableBuilder(
            valueListenable: report,
            builder: (_, peer, _) => PeerRelayControl(
              peer: peer,
              peers: const [
                {
                  'nodePublicKey': 'relay-key',
                  'name': 'Relay',
                  'online': true,
                  'canRelay': true,
                  'peerTransport': 'auto',
                },
                {
                  'nodePublicKey': 'new-relay-key',
                  'name': 'New relay',
                  'online': true,
                  'canRelay': true,
                  'peerTransport': 'tcp',
                },
                {
                  'nodePublicKey': 'offline-key',
                  'name': 'Offline relay',
                  'online': false,
                  'canRelay': true,
                },
              ],
              onSelected: (target, relay) async => selection = (target, relay),
              onSetTransport: (peer, protocol) async =>
                  transportSelection = (peer, protocol),
            ),
          ),
        ),
      ),
    );
    await tester.tap(find.text('Path settings'));
    await tester.pumpAndSettle();
    final diagram = find.byKey(const ValueKey('peer-path-diagram'));
    for (final node in ['Local', 'Relay', 'Later hop', 'Target']) {
      expect(
        find.descendant(of: diagram, matching: find.text(node)),
        findsOneWidget,
      );
    }
    expect(
      find.descendant(of: diagram, matching: find.text('UDP')),
      findsOneWidget,
    );
    expect(
      find.descendant(of: diagram, matching: find.text('Hysteria2')),
      findsOneWidget,
    );
    expect(
      find.descendant(of: diagram, matching: find.text('AnyTLS')),
      findsOneWidget,
    );

    final protocolPicker = find.byKey(const ValueKey('peer-transport'));
    await tester.tap(
      find.descendant(of: protocolPicker, matching: find.text('TCP')),
    );
    await tester.pumpAndSettle();
    expect(transportSelection, ('relay-key', 'tcp'));
    expect(
      find.descendant(of: diagram, matching: find.text('UDP')),
      findsOneWidget,
    );
    expect(
      find.descendant(of: diagram, matching: find.text('TCP')),
      findsNothing,
    );

    // Dialog stays open for continuous editing of relay & protocol in one pass.
    final relayPicker = find.byKey(const ValueKey('peer-relay-target-key'));
    expect(find.text('Offline relay'), findsNothing);
    await tester.tap(
      find.descendant(of: relayPicker, matching: find.text('New relay')),
    );
    await tester.pumpAndSettle();
    expect(selection, ('target-key', 'new-relay-key'));
    expect(find.text('Relay selection saved'), findsOneWidget);
    expect(
      find.descendant(of: diagram, matching: find.text('Waiting for route')),
      findsOneWidget,
    );
    expect(
      find.descendant(of: diagram, matching: find.text('Later hop')),
      findsNothing,
    );

    report.value = {
      ...report.value,
      'peerRelay': 'new-relay-key',
      'pathHops': [
        {'from': 'Local', 'to': 'New relay', 'toKey': 'new-relay-key'},
        {'from': 'New relay', 'to': 'Target', 'protocol': 'hy2'},
      ],
    };
    await tester.pumpAndSettle();
    expect(
      find.descendant(of: diagram, matching: find.text('New relay')),
      findsOneWidget,
    );
    expect(
      find.descendant(of: diagram, matching: find.text('Hysteria2')),
      findsOneWidget,
    );
    expect(
      find.descendant(of: diagram, matching: find.text('—')),
      findsOneWidget,
    );
    expect(
      find.descendant(of: diagram, matching: find.text('TCP')),
      findsNothing,
    );

    report.value = {
      ...report.value,
      'peerRelay': 'auto',
      'activePath': 'relay',
      'pathHops': [
        {'from': 'Local', 'to': 'Center relay', 'protocol': 'HTTPS'},
        {'from': 'Center relay', 'to': 'Target'},
      ],
    };
    await tester.pumpAndSettle();
    expect(
      find.descendant(of: diagram, matching: find.text('HTTPS')),
      findsOneWidget,
    );
    expect(
      find.descendant(of: diagram, matching: find.text('Editable hop')),
      findsNothing,
    );
    expect(find.byKey(const ValueKey('peer-transport')), findsNothing);
  });

  testWidgets(
    'relay dialog offers one-click unlock when direct link is locked',
    (tester) async {
      (String, String)? transportSelection;
      (String, String)? relaySelection;
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: PeerRelayControl(
              peer: const {
                'nodePublicKey': 'target-key',
                'name': 'Target',
                'peerRelay': 'auto',
                'peerTransport': 'udp',
                'activePath': 'direct-udp',
                'pathHops': [
                  {
                    'from': 'Local',
                    'to': 'Target',
                    'toKey': 'target-key',
                    'protocol': 'udp',
                  },
                ],
              },
              peers: const [
                {
                  'nodePublicKey': 'relay-key',
                  'name': 'SG Relay',
                  'online': true,
                  'canRelay': true,
                  'rttMillis': 18.4,
                  'activePath': 'direct-hy2',
                  'peerTransport': 'auto',
                },
              ],
              onSelected: (target, relay) async =>
                  relaySelection = (target, relay),
              onSetTransport: (peer, protocol) async =>
                  transportSelection = (peer, protocol),
            ),
          ),
        ),
      );
      await tester.tap(find.text('Path settings'));
      await tester.pumpAndSettle();
      expect(find.text('Switch direct link to Auto'), findsOneWidget);

      await tester.tap(find.text('Switch direct link to Auto'));
      await tester.pumpAndSettle();
      expect(transportSelection, ('target-key', 'auto'));
      expect(find.text('18.4 ms'), findsOneWidget);

      await tester.tap(find.text('SG Relay'));
      await tester.pumpAndSettle();
      expect(relaySelection, ('target-key', 'relay-key'));
    },
  );

  testWidgets('long relay paths scroll independently on narrow screens', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(390, 580));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: PeerRelayControl(
            peer: {
              'name': 'Destination',
              'nodePublicKey': 'destination',
              'peerRelay': 'auto',
              'pathHops': [
                for (var hop = 1; hop <= 8; hop++)
                  {
                    'from': hop == 1 ? 'Local' : 'Relay ${hop - 1}',
                    'to': hop == 8 ? 'Destination' : 'Relay $hop',
                  },
              ],
            },
            peers: const [],
            onSelected: (_, _) async {},
          ),
        ),
      ),
    );
    await tester.tap(find.text('Path settings'));
    await tester.pumpAndSettle();
    final diagram = find.byKey(const ValueKey('peer-path-diagram'));
    final destination = find.descendant(
      of: diagram,
      matching: find.text('Destination'),
    );
    final selection = find.byKey(const ValueKey('peer-relay-destination'));
    expect(destination.hitTestable(), findsNothing);
    expect(selection.hitTestable(), findsOneWidget);
    await tester.drag(diagram, const Offset(0, -315));
    await tester.pumpAndSettle();
    expect(destination.hitTestable(), findsOneWidget);
    expect(selection.hitTestable(), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('shows the saved protocol and sends an enabled selection', (
    tester,
  ) async {
    String? selection;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: PeerTransportControl(
            current: 'udp',
            listeners: const {'udp': '0.0.0.0:41641', 'tcp': '0.0.0.0:41642'},
            onSelected: (value) async => selection = value,
          ),
        ),
      ),
    );
    final dropdown = find.byKey(const ValueKey('peer-transport'));
    expect(tester.widget<DropdownButton<String>>(dropdown).value, 'udp');
    final items = tester.widget<DropdownButton<String>>(dropdown).items!;
    expect(items.firstWhere((item) => item.value == 'hy2').enabled, isFalse);
    await tester.tap(dropdown);
    await tester.pumpAndSettle();
    await tester.tap(find.text('TCP').last);
    await tester.pumpAndSettle();
    expect(selection, 'tcp');

    await tester.tap(dropdown);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Automatic').last);
    await tester.pumpAndSettle();
    expect(selection, 'auto');
  });

  for (final width in [1100.0, 860.0]) {
    testWidgets('topology keeps full node details at $width', (tester) async {
      final semantics = tester.ensureSemantics();
      await tester.binding.setSurfaceSize(Size(width, 730));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.pumpWidget(
        MaterialApp(
          theme: ackTierTheme(Brightness.light, platform: TargetPlatform.linux),
          home: Scaffold(
            body: LocalNodeOverview(
              status: {
                'state': 'Running',
                'networkAuthorized': true,
                'selfNodeKey': 'home',
                'selfName': 'trusted-node',
                'ipv4': '10.77.77.1',
                'serverUrl': 'https://center.example:15662',
                'relayConnected': true,
                'centerRelaySignalingOnly': true,
                'activeProtocols': {
                  'udp': '127.0.0.1:2000',
                  'tcp': '127.0.0.1:2001',
                },
                'peers': [
                  {
                    'nodeKey': 'hk',
                    'nodePublicKey': 'nodekey:hong-kong',
                    'peerTransport': 'tcp',
                    'name': 'yecao-hk',
                    'online': true,
                    'ipv4': '10.77.77.2',
                    'activePath': 'direct-tcp',
                    'rttMillis': 153.2,
                    'lossRate': .01,
                    'pathDelivery': {'sentMbps': 1, 'deliveredMbps': .9},
                    'reversePathLoad': {'mbps': 15, 'loss': .01},
                  },
                ],
              },
              rxSeries: const [],
              txSeries: const [],
              events: const [],
              busy: false,
              apiUrl: 'unix:///run/acktier/acktierd.sock',
              onRefresh: () {},
              onApplyExitNode:
                  (_, _, _, {blockL2Outbound, settingsOnly = false, bypassDomains, bypassDns}) async {},
              onStartDaemon: () {},
              onOpenLogs: () {},
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      final dropdown = find.byKey(const ValueKey('peer-transport'));
      final detail = find.byKey(const ValueKey('mesh-topology-detail'));
      final graph = find.byKey(const ValueKey('mesh-topology-canvas'));
      try {
        expect(
          find.bySemanticsLabel(
            RegExp('Center connection: trusted-node, yecao-hk'),
          ),
          findsOneWidget,
        );
      } finally {
        semantics.dispose();
      }
      expect(dropdown, findsNothing);
      await tester.ensureVisible(graph);
      await tester.pumpAndSettle();
      // The unobstructed data-plane cable and midpoint pill span directly between nodes.
      final linkPill = find.descendant(
        of: graph,
        matching: find.text('TCP · 153.2 ms'),
      );
      expect(linkPill, findsOneWidget);
      await tester.tap(linkPill);
      await tester.pumpAndSettle();
      expect(
        find.descendant(of: detail, matching: find.text('yecao-hk')),
        findsWidgets,
      );
      expect(dropdown, findsNothing);
      expect(
        find.descendant(
          of: detail,
          matching: find.byType(SingleChildScrollView),
        ),
        findsNothing,
      );
      if (width >= 1000) {
        expect(
          tester.getRect(detail).left,
          greaterThan(tester.getRect(graph).right),
        );
      } else {
        expect(
          tester.getRect(detail).top,
          greaterThan(tester.getRect(graph).bottom),
        );
      }
      final copy = find.descendant(
        of: detail,
        matching: find.text('Copy address'),
      );
      for (final label in [
        'Virtual address',
        'Link protocol',
        'Inbound load probe',
      ]) {
        final item = find.descendant(of: detail, matching: find.text(label));
        expect(item, findsOneWidget);
        expect(tester.getRect(item).bottom, lessThan(tester.getRect(copy).top));
      }
      await tester.ensureVisible(copy);
      await tester.pumpAndSettle();
      expect(copy.hitTestable(), findsOneWidget);

      expect(tester.takeException(), isNull);
    });
  }

  testWidgets('nodes edit separate direct links and show relay hops', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1100, 810));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final client = _LinkClient();
    final exits = <String?>[];
    addTearDown(client.close);
    await tester.pumpWidget(
      MaterialApp(
        theme: ackTierTheme(Brightness.light, platform: TargetPlatform.linux),
        home: Scaffold(
          body: LocalNodePeersTab(
            client: client,
            mesh: {
              'routes': [
                {
                  'targetName': 'edge-d',
                  'hopChain': ['local', 'stale-hop', 'edge-d'],
                },
              ],
            },
            status: {
              'state': 'Running',
              'networkAuthorized': true,
              'exitNode': 'edge-a',
              'exitNodeState': 'reachable',
              'exitSystemRoutes': false,
              'activeProtocols': {
                'udp': '1000',
                'tcp': '1001',
                'anytls': '1002',
              },
              'peers': [
                {
                  'name': 'edge-c',
                  'nodePublicKey': 'nodekey:c',
                  'online': false,
                  'activePath': 'unavailable-anytls',
                  'peerTransport': 'anytls',
                  'udpPunch': 'unconfirmed',
                },
                {
                  'name': 'edge-d',
                  'nodePublicKey': 'nodekey:d',
                  'ipv4': '10.77.0.4',
                  'online': true,
                  'activePath': 'peer-relay',
                  'peerTransport': 'auto',
                  'peerRelay': 'auto',
                  'meshHops': 'local -> edge-a -> edge-d',
                  'udpPunch': 'probing',
                },
                {
                  'name': 'edge-a',
                  'nodePublicKey': 'nodekey:a',
                  'ipv4': '10.77.0.2',
                  'online': true,
                  'canRelay': true,
                  'activePath': 'direct-udp',
                  'peerTransport': 'udp',
                  'udpPunch': 'verified',
                },
              ],
            },
            onRefresh: () {},
            onSetExitNode: (node) async => exits.add(node),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    Finder linkPicker(String key) => find.descendant(
      of: find.byKey(ValueKey('nodekey:$key')),
      matching: find.byKey(const ValueKey('peer-transport')),
    );
    final first = linkPicker('a');
    final second = linkPicker('c');
    final relayed = linkPicker('d');
    expect(tester.widget<DropdownButton<String>>(first).value, 'udp');
    expect(tester.widget<DropdownButton<String>>(second).value, 'anytls');
    expect(tester.widget<DropdownButton<String>>(relayed).value, 'auto');
    expect(find.text('Tags'), findsOneWidget);
    expect(find.text('Can relay'), findsOneWidget);
    expect(find.text('Active exit'), findsOneWidget);
    expect(find.descendant(of: find.byKey(const ValueKey('nodekey:d')), matching: find.text('Punching')), findsOneWidget);
    expect(find.descendant(of: find.byKey(const ValueKey('nodekey:a')), matching: find.text('Punched')), findsOneWidget);
    expect(find.text('Punch timeout'), findsNothing);
    expect(find.text('· Relay'), findsNothing);
    expect(find.text('10.77.0.4 · peer-relay'), findsOneWidget);
    expect(
      tester.getTopLeft(find.text('10.77.0.2 · direct-udp')).dy,
      lessThan(tester.getTopLeft(find.text('10.77.0.4 · peer-relay')).dy),
    );
    expect(find.text('stale-hop'), findsNothing);
    final clearExit = find.text('Clear exit node');
    await tester.tap(find.text('Retry exit'));
    await tester.tap(clearExit);
    await tester.pumpAndSettle();
    expect(exits, [null, '']);
    expect(find.textContaining('local → edge-a → edge-d'), findsOneWidget);
    await tester.ensureVisible(second);
    await tester.pumpAndSettle();
    await tester.tap(second);
    await tester.pumpAndSettle();
    await tester.tap(find.text('TCP').last);
    await tester.pumpAndSettle();
    expect(client.changes, [('nodekey:c', 'tcp')]);
    expect(tester.widget<DropdownButton<String>>(first).value, 'udp');
    await tester.ensureVisible(relayed);
    await tester.pumpAndSettle();
    await tester.tap(relayed);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Force direct').last);
    await tester.pumpAndSettle();
    expect(client.changes, [('nodekey:c', 'tcp'), ('nodekey:d', 'direct')]);
  });

  testWidgets('an unreachable selected exit is not shown as active', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1100, 810));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final client = _LinkClient();
    final exits = <String?>[];
    addTearDown(client.close);
    await tester.pumpWidget(
      MaterialApp(
        theme: ackTierTheme(Brightness.light, platform: TargetPlatform.linux),
        home: Scaffold(
          body: LocalNodePeersTab(
            client: client,
            mesh: null,
            status: const {
              'state': 'Running',
              'networkAuthorized': true,
              'exitNode': 'edge-a',
              'exitNodeState': 'unreachable',
              'peers': [
                {
                  'name': 'edge-a',
                  'nodePublicKey': 'nodekey:a',
                  'ipv4': '10.77.0.2',
                  'online': false,
                  'activePath': 'idle',
                  'approvedRoutes': ['0.0.0.0/0'],
                },
              ],
            },
            onRefresh: () {},
            onSetExitNode: (node) async => exits.add(node),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('Active exit'), findsNothing);
    expect(find.text('Selected exit'), findsOneWidget);
    await tester.tap(find.text('Clear exit node'));
    expect(exits, ['']);
  });

  testWidgets('desktop current path excludes unreported configured hops', (
    tester,
  ) async {
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: PeerRelayControl(
            reportedPathOnly: true,
            peer: const {
              'nodePublicKey': 'key-c',
              'name': 'Node C',
              'peerRelay': 'key-b',
              'activePath': 'unavailable-hy2',
              'peerRelayHops': [
                {'peer': 'key-b', 'protocol': 'udp'},
                {'peer': 'key-c', 'protocol': 'hy2'},
              ],
            },
            peers: const [
              {
                'nodePublicKey': 'key-b',
                'name': 'Node B',
                'online': true,
                'canRelay': true,
              },
            ],
            onSelected: (_, _) async {},
            onSelectRelayHops: (_, _, _) async {},
          ),
        ),
      ),
    );
    await tester.tap(find.text('Path settings'));
    await tester.pumpAndSettle();
    expect(find.text('No path reported'), findsOneWidget);
    expect(find.text('2 hops'), findsNothing);
    expect(find.byKey(const ValueKey('peer-hop-proto-1')), findsOneWidget);
  });

  testWidgets(
    'configures per-hop protocols and multi-hop relay chain from origin',
    (tester) async {
      (String, String, List<Map<String, Object?>>)? savedChain;
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: PeerRelayControl(
              peer: const {
                'nodePublicKey': 'key-c',
                'name': 'Node C',
                'peerRelay': 'key-b',
                'activePath': 'peer-relay',
                'peerRelayHops': [
                  {'peer': 'key-b', 'name': 'Node B', 'protocol': 'auto'},
                  {'peer': 'key-c', 'name': 'Node C', 'protocol': 'auto'},
                ],
                'pathHops': [
                  {
                    'from': 'Node A',
                    'to': 'Node B',
                    'toKey': 'key-b',
                    'protocol': 'udp',
                  },
                  {
                    'from': 'Node B',
                    'to': 'Node C',
                    'toKey': 'key-c',
                    'protocol': 'udp',
                  },
                ],
              },
              peers: const [
                {
                  'nodePublicKey': 'key-b',
                  'name': 'Node B',
                  'online': true,
                  'canRelay': true,
                  'peerTransport': 'auto',
                },
                {
                  'nodePublicKey': 'key-d',
                  'name': 'Node D',
                  'online': true,
                  'canRelay': true,
                  'peerTransport': 'auto',
                },
                {
                  'nodePublicKey': 'key-e',
                  'name': 'Node E',
                  'online': true,
                  'canRelay': true,
                  'peerTransport': 'auto',
                },
              ],
              listeners: const {'tcp': '0.0.0.0:41642'},
              onSelected: (_, _) async {},
              onSelectRelayHops: (target, relay, hops) async {
                savedChain = (target, relay, hops);
              },
            ),
          ),
        ),
      );

      await tester.tap(find.text('Path settings'));
      await tester.pumpAndSettle();

      // Hop 1 (Node A → Node B): set TCP; Hop 2 (Node B → Node C): set Hysteria2
      // even though Node A itself only has TCP locally!
      final hop0 = find.byKey(const ValueKey('peer-hop-proto-0'));
      final hop1 = find.byKey(const ValueKey('peer-hop-proto-1'));
      expect(find.text('Node A → Node B'), findsOneWidget);
      expect(find.text('Node B → Node C'), findsOneWidget);

      await tester.tap(find.descendant(of: hop0, matching: find.text('TCP')));
      await tester.pumpAndSettle();
      expect(savedChain?.$1, 'key-c');
      expect(savedChain?.$2, 'key-b');
      expect(savedChain?.$3, [
        {'peer': 'key-b', 'protocol': 'tcp'},
        {'peer': 'key-c', 'protocol': 'auto'},
      ]);

      await tester.ensureVisible(hop1);
      await tester.pumpAndSettle();
      await tester.tap(
        find.descendant(of: hop1, matching: find.text('Hysteria2')),
      );
      await tester.pumpAndSettle();
      expect(savedChain?.$3, [
        {'peer': 'key-b', 'protocol': 'tcp'},
        {'peer': 'key-c', 'protocol': 'hy2'},
      ]);

      // Directly select Hop 2 (Node D) and Hop 3 (Node E) to build Node A → B → D → E → C.
      final slot1 = find.byKey(const ValueKey('peer-hop-slot-1'));
      await tester.ensureVisible(slot1);
      await tester.pumpAndSettle();
      await tester.tap(slot1);
      await tester.pumpAndSettle();
      await tester.tap(find.text('Node D').last);
      await tester.pumpAndSettle();
      expect(savedChain?.$3, [
        {'peer': 'key-b', 'protocol': 'tcp'},
        {'peer': 'key-d', 'protocol': 'auto'},
        {'peer': 'key-c', 'protocol': 'hy2'},
      ]);

      final slot2 = find.byKey(const ValueKey('peer-hop-slot-2'));
      await tester.ensureVisible(slot2);
      await tester.pumpAndSettle();
      await tester.tap(slot2);
      await tester.pumpAndSettle();
      await tester.tap(find.text('Node E').last);
      await tester.pumpAndSettle();
      expect(savedChain?.$3, [
        {'peer': 'key-b', 'protocol': 'tcp'},
        {'peer': 'key-d', 'protocol': 'auto'},
        {'peer': 'key-e', 'protocol': 'auto'},
        {'peer': 'key-c', 'protocol': 'hy2'},
      ]);
    },
  );
}

class _LinkClient extends LocalNodeClient {
  final changes = <(String, String)>[];

  @override
  Future<void> setPeerTransport(String peer, String protocol) async {
    changes.add((peer, protocol));
  }
}
