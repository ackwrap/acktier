import 'package:acktier_app/acktier.dart';
import 'package:acktier_app/src/ui/exit_no_fallback_dialog.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

typedef _RecordedBypassCall = ({
  String? exitNode,
  bool? allowLan,
  List<String>? ips,
  List<String>? domains,
  List<String>? directDns,
});

class _DirectBypassBackend extends LocalNodeBackend {
  String exitNode = 'yecao-hk';
  bool allowLanAccess = true;
  List<String> exitBypass = [];
  List<String> exitBypassDomains = [];
  List<String> exitBypassDns = [];
  final calls = <_RecordedBypassCall>[];

  @override
  Future<Json> status() async => {
    'state': 'Running',
    'networkAuthorized': true,
    'systemTUN': true,
    'exitSystemRoutes': exitNode.isNotEmpty,
    'selfName': 'workstation',
    'ipv4': '10.77.77.1',
    'exitNode': exitNode,
    'allowLanAccess': allowLanAccess,
    'exitBypass': List<String>.from(exitBypass),
    'exitBypassDomains': List<String>.from(exitBypassDomains),
    'exitBypassDns': List<String>.from(exitBypassDns),
    'peers': [
      {
        'name': 'yecao-hk',
        'ipv4': '10.77.77.2',
        'online': true,
        'approvedRoutes': ['0.0.0.0/0'],
      },
    ],
  };

  @override
  Future<void> setExitNode(
    String? exitNode, {
    bool? allowLanAccess,
    bool? blockL2Outbound,
    bool? blockDirectBypass,
    bool? exitNoFallback,
    List<String>? exitBypass,
    List<String>? exitBypassDomains,
    List<String>? exitBypassDns,
  }) async {
    calls.add((
      exitNode: exitNode,
      allowLan: allowLanAccess,
      ips: exitBypass,
      domains: exitBypassDomains,
      directDns: exitBypassDns,
    ));
    if (exitNode != null) this.exitNode = exitNode;
    if (allowLanAccess != null) this.allowLanAccess = allowLanAccess;
    if (exitBypass != null) this.exitBypass = List<String>.from(exitBypass);
    if (exitBypassDomains != null) {
      this.exitBypassDomains = List<String>.from(exitBypassDomains);
    }
    if (exitBypassDns != null) {
      this.exitBypassDns = List<String>.from(exitBypassDns);
    }
  }
}

void main() {
  test('normalizes domain direct rules and validates custom direct DNS', () {
    expect(normalizeExitBypassDomainRule('baidu.com'), 'baidu.com');
    expect(normalizeExitBypassDomainRule('.baidu.com'), 'baidu.com');
    expect(normalizeExitBypassDomainRule('*.example.com'), 'example.com');
    expect(normalizeExitBypassDomainRule('.cn'), '.cn');
    expect(normalizeExitBypassDomainRule('*.cn'), '.cn');
    expect(normalizeExitBypassDomainRule('CN'), '.cn');
    expect(
      normalizeExitBypassDomainRule('full:API.Example.com'),
      'full:api.example.com',
    );
    expect(
      normalizeExitBypassDomainRule('=api.example.com'),
      'full:api.example.com',
    );
    expect(normalizeExitBypassDomainRule('keyword:Corp'), 'keyword:corp');

    expect(normalizeExitBypassDomainRule('https://baidu.com/path'), isNull);
    expect(normalizeExitBypassDomainRule('baidu.com/api'), isNull);
    expect(normalizeExitBypassDomainRule('192.168.100.1'), isNull);
    expect(normalizeExitBypassDomainRule('2001:db8::1'), isNull);

    expect(normalizeExitBypassDirectDns('223.5.5.5'), '223.5.5.5');
    expect(normalizeExitBypassDirectDns('119.29.29.29:53'), '119.29.29.29:53');
    expect(normalizeExitBypassDirectDns('2400:3200::1'), '2400:3200::1');
    expect(
      normalizeExitBypassDirectDns('[2400:3200::1]:5353'),
      '[2400:3200::1]:5353',
    );
    expect(normalizeExitBypassDirectDns('dns.alidns.com'), isNull);
    expect(normalizeExitBypassDirectDns('223.5.5.5:70000'), isNull);
  });

  for (final width in [1024.0, 1360.0]) {
    testWidgets(
      'exit defaults to LAN and edits explicit destinations at $width',
      (tester) async {
        await tester.binding.setSurfaceSize(Size(width, 920));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        final updates = <(bool, List<String>?)>[];
        final l2Updates = <bool?>[];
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
                  onApplyExitNode: (
                    _,
                    allowLan,
                    bypass, {
                    blockL2Outbound,
                    settingsOnly = false,
                    bypassDomains,
                    bypassDns,
                  }) async {
                    updates.add((allowLan, bypass));
                    l2Updates.add(blockL2Outbound);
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
        final lanCheckbox = find.descendant(
          of: find.ancestor(
            of: find.text('Allow local LAN'),
            matching: find.byType(InkWell),
          ),
          matching: find.byType(Checkbox),
        );
        final l2Checkbox = find.descendant(
          of: find.byKey(const ValueKey('overview-block-l2-outbound')),
          matching: find.byType(Checkbox),
        );
        expect(tester.widget<Checkbox>(lanCheckbox).value, isTrue);
        expect(tester.widget<Checkbox>(l2Checkbox).value, isFalse);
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

        await tester.tap(find.byKey(const ValueKey('overview-block-l2-outbound')));
        await tester.pumpAndSettle();
        expect(l2Updates.last, isTrue);
      },
    );
  }

  testWidgets(
    'Direct rules section starts collapsed, expands on click with domain and custom DNS inputs only, and sends all fields on Save & Apply',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1280, 960));
      addTearDown(() => tester.binding.setSurfaceSize(null));

      final recorded = <_RecordedBypassCall>[];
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

      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: LocalNodeOverview(
              status: status,
              rxSeries: const [],
              txSeries: const [],
              events: const [],
              busy: false,
              apiUrl: 'http://127.0.0.1:41920',
              onRefresh: () {},
              onApplyExitNode: (
                exitNode,
                allowLan,
                bypass, {
                blockL2Outbound,
                settingsOnly = false,
                bypassDomains,
                bypassDns,
              }) async {
                recorded.add((
                  exitNode: exitNode,
                  allowLan: allowLan,
                  ips: bypass,
                  domains: bypassDomains,
                  directDns: bypassDns,
                ));
              },
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Open Direct Bypass dialog.
      await tester.tap(find.text('Edit'));
      await tester.pumpAndSettle();

      // IP/CIDR input is visible immediately, while Direct rules section is collapsed by default.
      expect(find.byKey(const ValueKey('exit-bypass-ip-input')), findsOneWidget);
      expect(find.text('Direct rules'), findsOneWidget);
      expect(find.text('Click to configure'), findsOneWidget);
      expect(
        find.byKey(const ValueKey('exit-bypass-domain-input')),
        findsNothing,
      );
      expect(find.byKey(const ValueKey('exit-bypass-dns-input')), findsNothing);

      // Typing a domain in the IP/CIDR box gives a helpful hint pointing to Direct rules below.
      await tester.enterText(
        find.byKey(const ValueKey('exit-bypass-ip-input')),
        'baidu.com',
      );
      await tester.tap(find.byKey(const ValueKey('exit-bypass-ip-add')));
      await tester.pumpAndSettle();
      expect(
        find.text(
          'Enter IP/CIDR here. For domains, expand "Direct rules" below.',
        ),
        findsOneWidget,
      );

      // Add a valid IP/CIDR entry.
      await tester.enterText(
        find.byKey(const ValueKey('exit-bypass-ip-input')),
        '192.168.100.0/24',
      );
      await tester.tap(find.byKey(const ValueKey('exit-bypass-ip-add')));
      await tester.pumpAndSettle();
      expect(find.widgetWithText(InputChip, '192.168.100.0/24'), findsOneWidget);

      // Click header to expand Direct rules: only Domain Rules + Custom Direct DNS inputs (no CN toggle).
      await tester.tap(find.text('Direct rules'));
      await tester.pumpAndSettle();

      expect(find.byType(Switch), findsNothing);
      expect(
        find.byKey(const ValueKey('exit-bypass-domain-input')),
        findsOneWidget,
      );
      expect(find.byKey(const ValueKey('exit-bypass-dns-input')), findsOneWidget);

      // Add domain rules (*.example.com -> example.com, .cn).
      await tester.enterText(
        find.byKey(const ValueKey('exit-bypass-domain-input')),
        '*.example.com, .cn',
      );
      await tester.tap(find.byKey(const ValueKey('exit-bypass-domain-add')));
      await tester.pumpAndSettle();
      expect(find.widgetWithText(InputChip, 'example.com'), findsOneWidget);
      expect(find.widgetWithText(InputChip, '.cn'), findsOneWidget);
      expect(find.text('2 domains'), findsOneWidget);

      // Add custom direct DNS (223.5.5.5).
      await tester.enterText(
        find.byKey(const ValueKey('exit-bypass-dns-input')),
        '223.5.5.5',
      );
      await tester.tap(find.byKey(const ValueKey('exit-bypass-dns-add')));
      await tester.pumpAndSettle();
      expect(find.widgetWithText(InputChip, '223.5.5.5'), findsOneWidget);
      expect(find.text('2 domains · Custom DNS'), findsOneWidget);

      // Save & apply from dialog.
      await tester.tap(find.text('Save & apply'));
      await tester.pumpAndSettle();

      expect(recorded, hasLength(1));
      expect(recorded.last.exitNode, isNull);
      expect(recorded.last.ips, ['192.168.100.0/24']);
      expect(recorded.last.domains, ['example.com', '.cn']);
      expect(recorded.last.directDns, ['223.5.5.5']);

      // Overview pill shows combined preview and total rule count badge (2 domains + 1 IP = 3).
      expect(
        find.text('example.com, .cn, 192.168.100.0/24'),
        findsOneWidget,
      );
      expect(find.text('3'), findsOneWidget);

      // Clicking Apply on Overview while status has not yet echoed still submits all dirty fields.
      await tester.tap(find.text('Apply'));
      await tester.pumpAndSettle();
      expect(recorded, hasLength(2));
      expect(recorded.last.ips, ['192.168.100.0/24']);
      expect(recorded.last.domains, ['example.com', '.cn']);
      expect(recorded.last.directDns, ['223.5.5.5']);
    },
  );

  testWidgets(
    'LocalNodeConsole sends exitBypassDomains and exitBypassDns to backend and renders Chinese summary badge when collapsed',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1280, 960));
      addTearDown(() => tester.binding.setSurfaceSize(null));

      final backend = _DirectBypassBackend();
      await tester.pumpWidget(
        MaterialApp(
          locale: const Locale('zh'),
          supportedLocales: const [Locale('en'), Locale('zh')],
          localizationsDelegates: GlobalMaterialLocalizations.delegates,
          home: LocalNodeConsole(
            client: backend,
            capabilities: const {NodeCapability.exitNode},
            autoPoll: false,
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('直连例外'), findsOneWidget);
      await tester.tap(find.text('编辑'));
      await tester.pumpAndSettle();

      // Collapsed by default in Chinese locale too.
      expect(find.text('直连规则'), findsOneWidget);
      expect(find.text('点击展开配置'), findsOneWidget);
      expect(
        find.byKey(const ValueKey('exit-bypass-domain-input')),
        findsNothing,
      );

      // Expand, add domains + DNS, save.
      await tester.tap(find.text('直连规则'));
      await tester.pumpAndSettle();
      expect(find.byType(Switch), findsNothing);

      await tester.enterText(
        find.byKey(const ValueKey('exit-bypass-domain-input')),
        '*.example.com, full:api.corp.internal',
      );
      await tester.enterText(
        find.byKey(const ValueKey('exit-bypass-dns-input')),
        '223.5.5.5, 119.29.29.29',
      );
      await tester.tap(find.text('保存并立即生效'));
      await tester.pumpAndSettle();

      expect(backend.calls, hasLength(1));
      expect(backend.calls.single.exitNode, isNull);
      expect(backend.exitBypass, isEmpty);
      expect(
        backend.exitBypassDomains,
        ['example.com', 'full:api.corp.internal'],
      );
      expect(backend.exitBypassDns, ['223.5.5.5', '119.29.29.29']);

      // Overview preview in Chinese reflects configured domains and rule count 2.
      expect(find.text('example.com, full:api.corp.internal'), findsOneWidget);
      expect(find.text('2'), findsOneWidget);

      // Re-opening dialog starts collapsed again while showing the active Chinese summary pill.
      await tester.tap(find.text('编辑'));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const ValueKey('exit-bypass-domain-input')),
        findsNothing,
      );
      expect(find.text('2 条域名 · 自定义 DNS'), findsOneWidget);
      await tester.tap(find.text('取消'));
      await tester.pumpAndSettle();
    },
  );

  testWidgets(
    'strict protection confirm dialog lists domain direct bypass rules when configured',
    (tester) async {
      await tester.pumpWidget(
        MaterialApp(
          home: Builder(
            builder: (context) => Scaffold(
              body: TextButton(
                onPressed: () {
                  showExitNoFallbackConfirmDialog(
                    context,
                    exitNode: 'yecao-hk',
                    allowLan: true,
                    exitBypass: const ['192.168.100.0/24'],
                    exitBypassDomains: const ['example.com', '.cn'],
                  );
                },
                child: const Text('Open confirm'),
              ),
            ),
          ),
        ),
      );
      await tester.tap(find.text('Open confirm'));
      await tester.pumpAndSettle();

      expect(
        find.textContaining('Direct bypass (IP/CIDR): 192.168.100.0/24'),
        findsOneWidget,
      );
      expect(
        find.textContaining('Direct bypass (domains): example.com, .cn'),
        findsOneWidget,
      );
    },
  );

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
              onApplyExitNode:
                  (_, _, _, {blockL2Outbound, settingsOnly = false, bypassDomains, bypassDns}) async {},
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
