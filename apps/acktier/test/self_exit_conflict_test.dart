import 'dart:async';

import 'package:acktier_app/acktier.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

class _SelfExitConflictBackend extends LocalNodeBackend {
  _SelfExitConflictBackend({
    this.exitNode = '',
    this.selfIsExitNode = false,
    this.exitConflictCleared = '',
  });

  String exitNode;
  bool selfIsExitNode;
  String exitConflictCleared;
  String exitConflictPending = '';
  final setExitCalls = <String?>[];
  final _watchController = StreamController<Json>.broadcast();

  Json buildStatus() => {
    'state': 'Running',
    'networkAuthorized': true,
    'systemTUN': true,
    'exitSystemRoutes': exitNode.isNotEmpty,
    'selfName': 'desktop-node',
    'selfNodeKey': 'node-self',
    'ipv4': '10.77.77.8',
    'exitNode': exitNode,
    'selfIsExitNode': selfIsExitNode,
    if (exitConflictPending.isNotEmpty) 'exitConflictPending': exitConflictPending,
    if (exitConflictCleared.isNotEmpty)
      'exitConflictCleared': exitConflictCleared,
    'allowLanAccess': true,
    'blockDirectBypass': false,
    'exitNoFallback': false,
    'peers': [
      {
        'name': 'exit-b',
        'nodeKey': 'node-exit-b',
        'nodePublicKey': 'pub-exit-b',
        'ipv4': '10.77.77.5',
        'online': true,
        'activePath': 'direct-udp',
        'approvedRoutes': ['0.0.0.0/0'],
      },
      {
        'name': 'exit-c',
        'nodeKey': 'node-exit-c',
        'nodePublicKey': 'pub-exit-c',
        'ipv4': '10.77.77.6',
        'online': true,
        'activePath': 'direct-udp',
        'approvedRoutes': ['::/0'],
      },
    ],
  };

  void pushSnapshot() {
    _watchController.add({'type': 'snapshot', 'status': buildStatus()});
  }

  Future<void> dispose() => _watchController.close();

  @override
  Future<Json> status() async => buildStatus();

  @override
  Stream<Json> watch() => _watchController.stream;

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
    setExitCalls.add(exitNode);
    if (exitNode != null) this.exitNode = exitNode;
  }

  @override
  Future<Json> ping(String target, {int timeoutMs = 3000}) async => {
    'rttMillis': 12.5,
    'via': 'direct-udp',
  };
}

Widget _wrapApp(
  Widget child, {
  Locale locale = const Locale('en'),
  TargetPlatform platform = TargetPlatform.windows,
}) {
  return MaterialApp(
    locale: locale,
    localizationsDelegates: GlobalMaterialLocalizations.delegates,
    supportedLocales: const [Locale('en'), Locale('zh')],
    theme: ackTierTheme(Brightness.dark, platform: platform),
    home: child,
  );
}

void main() {
  test('isSelfExitNodeStatus recognizes boolean selfIsExitNode flag', () {
    expect(isSelfExitNodeStatus(null), isFalse);
    expect(isSelfExitNodeStatus(const {}), isFalse);
    expect(isSelfExitNodeStatus({'selfIsExitNode': false}), isFalse);
    expect(isSelfExitNodeStatus({'selfIsExitNode': 'true'}), isFalse);
    expect(isSelfExitNodeStatus({'selfIsExitNode': true}), isTrue);
  });

  testWidgets(
    'live status update with exitConflictCleared pops up once and ignores duplicate polls',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1360, 960));
      addTearDown(() => tester.binding.setSurfaceSize(null));

      final backend = _SelfExitConflictBackend(
        exitNode: 'exit-b',
        selfIsExitNode: false,
      );
      addTearDown(backend.dispose);

      await tester.pumpWidget(
        _wrapApp(
          LocalNodeConsole(
            client: backend,
            autoPoll: true,
            capabilities: const {
              NodeCapability.exitNode,
              NodeCapability.nodes,
              NodeCapability.ping,
            },
          ),
        ),
      );
      backend.pushSnapshot();
      await tester.pumpAndSettle();

      expect(find.byType(AlertDialog), findsNothing);

      // Control Center approves this device as an exit node and clears exit-b.
      backend
        ..selfIsExitNode = true
        ..exitNode = ''
        ..exitConflictPending = 'exit-b';
      backend.pushSnapshot();
      await tester.pumpAndSettle();
      expect(find.byType(AlertDialog), findsNothing);
      expect(find.textContaining('Removal of the previous system routes'), findsOneWidget);
      backend
        ..exitConflictPending = ''
        ..exitConflictCleared = 'exit-b';
      backend.pushSnapshot();
      await tester.pumpAndSettle();

      expect(find.byType(AlertDialog), findsOneWidget);
      expect(find.text('This device is now an exit node'), findsOneWidget);
      expect(find.text('Previous global exit node: exit-b'), findsOneWidget);
      expect(
        find.text('External exit node automatically cleared'),
        findsOneWidget,
      );
      expect(find.text('How to use another exit node later'), findsOneWidget);

      // Rapid duplicate status polls while dialog is open must not stack another dialog.
      backend.pushSnapshot();
      await tester.pumpAndSettle();
      expect(find.byType(AlertDialog), findsOneWidget);

      // Dismiss dialog.
      await tester.tap(find.text('Got it'));
      await tester.pumpAndSettle();
      expect(find.byType(AlertDialog), findsNothing);

      // Subsequent poll with the same exitConflictCleared must NOT pop up again.
      backend.pushSnapshot();
      await tester.pumpAndSettle();
      expect(find.byType(AlertDialog), findsNothing);

      // Revoking self-exit resets acknowledgement; re-approving with an active exit alerts again.
      backend
        ..selfIsExitNode = false
        ..exitConflictCleared = ''
        ..exitNode = 'exit-c';
      backend.pushSnapshot();
      await tester.pumpAndSettle();
      expect(find.byType(AlertDialog), findsNothing);

      // Transition false -> true while previous live exit was exit-c (even without exitConflictCleared).
      backend
        ..selfIsExitNode = true
        ..exitNode = ''
        ..exitConflictCleared = '';
      backend.pushSnapshot();
      await tester.pumpAndSettle();

      expect(find.byType(AlertDialog), findsOneWidget);
      expect(find.text('Previous global exit node: exit-c'), findsOneWidget);
      await tester.tap(find.text('Got it'));
      await tester.pumpAndSettle();
      expect(find.byType(AlertDialog), findsNothing);
    },
  );

  testWidgets(
    'Overview displays self-exit banner, disables external exit & strict protection, and Details opens dialog',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1360, 960));
      addTearDown(() => tester.binding.setSurfaceSize(null));

      final backend = _SelfExitConflictBackend(
        exitNode: '',
        selfIsExitNode: true,
      );
      addTearDown(backend.dispose);

      await tester.pumpWidget(
        _wrapApp(
          LocalNodeConsole(
            client: backend,
            autoPoll: false,
            capabilities: const {
              NodeCapability.exitNode,
              NodeCapability.nodes,
              NodeCapability.ping,
            },
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Mutual-exclusion banner is visible.
      expect(
        find.text(
          'This device is approved as an exit node and cannot use another global exit node.',
        ),
        findsOneWidget,
      );

      // Global exit node selector is disabled (onChanged == null) and tapping does not open menu.
      final exitSelect = tester.widget<CockpitSelectField<String>>(
        find.byType(CockpitSelectField<String>),
      );
      expect(exitSelect.onChanged, isNull);
      await tester.tap(find.byType(CockpitSelectField<String>));
      await tester.pumpAndSettle();
      expect(find.textContaining('exit-b (10.77.77.5)'), findsNothing);

      // Strict exit protection option is disabled while selfIsExitNode == true.
      final protectionFinder = find.byKey(
        const ValueKey('exit-protection-select'),
      );
      await tester.ensureVisible(protectionFinder);
      await tester.pumpAndSettle();
      await tester.tap(protectionFinder);
      await tester.pumpAndSettle();
      expect(
        find.text('Unavailable while this device is an exit node'),
        findsOneWidget,
      );
      final strictButton = find.ancestor(
        of: find.text('Block bypass and block direct fallback'),
        matching: find.byType(MenuItemButton),
      );
      expect(tester.widget<MenuItemButton>(strictButton).onPressed, isNull);
      // Close menu before tapping Details.
      await tester.tapAt(const Offset(10, 10));
      await tester.pumpAndSettle();

      // Clicking Details opens the blocked-attempt explanation dialog.
      final detailsButton = find.text('Details');
      await tester.ensureVisible(detailsButton);
      await tester.pumpAndSettle();
      await tester.tap(detailsButton);
      await tester.pumpAndSettle();

      expect(find.byType(AlertDialog), findsOneWidget);
      expect(
        find.text('Cannot use another global exit node'),
        findsOneWidget,
      );
      expect(find.text('Exit node mutual exclusion'), findsOneWidget);
      expect(find.text('How to switch to another exit node'), findsOneWidget);

      await tester.tap(find.text('Got it'));
      await tester.pumpAndSettle();
      expect(find.byType(AlertDialog), findsNothing);
      expect(backend.setExitCalls, isEmpty);
    },
  );

  testWidgets(
    'Set as exit node in Peers tab and Topology opens conflict dialog and sends 0 setExitNode calls',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1360, 960));
      addTearDown(() => tester.binding.setSurfaceSize(null));

      final backend = _SelfExitConflictBackend(
        exitNode: '',
        selfIsExitNode: true,
      );
      addTearDown(backend.dispose);

      await tester.pumpWidget(
        _wrapApp(
          LocalNodeConsole(
            client: backend,
            autoPoll: false,
            capabilities: const {
              NodeCapability.exitNode,
              NodeCapability.nodes,
              NodeCapability.ping,
            },
          ),
        ),
      );
      await tester.pumpAndSettle();

      // 1) Switch to Nodes tab and click "Set as exit node" on exit-b.
      await tester.tap(find.text('Nodes'));
      await tester.pumpAndSettle();

      final setExitButtons = find.text('Set as exit node');
      expect(setExitButtons, findsWidgets);
      await tester.ensureVisible(setExitButtons.first);
      await tester.pumpAndSettle();
      await tester.tap(setExitButtons.first);
      await tester.pumpAndSettle();

      expect(find.byType(AlertDialog), findsOneWidget);
      expect(find.text('Cannot use another global exit node'), findsOneWidget);
      expect(find.text('Blocked target exit node: exit-b'), findsOneWidget);
      expect(backend.setExitCalls, isEmpty);

      await tester.tap(find.text('Got it'));
      await tester.pumpAndSettle();

      // 2) Verify standalone LocalNodeOverview topology node actions also intercept.
      var overviewExitCalls = 0;
      await tester.pumpWidget(
        _wrapApp(
          Scaffold(
            body: LocalNodeOverview(
              status: backend.buildStatus(),
              rxSeries: const [],
              txSeries: const [],
              events: const [],
              busy: false,
              apiUrl: 'http://127.0.0.1:41920',
              onRefresh: () {},
              onPing: backend.ping,
              onApplyExitNode:
                  (_, _, _, {blockL2Outbound, settingsOnly = false, bypassDomains, bypassDns}) async {
                overviewExitCalls++;
              },
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      final overviewSetExit = find.text('Set as exit node');
      expect(overviewSetExit, findsOneWidget);
      await tester.ensureVisible(overviewSetExit);
      await tester.pumpAndSettle();
      await tester.tap(overviewSetExit);
      await tester.pumpAndSettle();

      expect(find.byType(AlertDialog), findsOneWidget);
      expect(
        find.text('Cannot use another global exit node'),
        findsOneWidget,
      );
      expect(find.textContaining('Blocked target exit node:'), findsOneWidget);
      expect(overviewExitCalls, 0);
      expect(backend.setExitCalls, isEmpty);
    },
  );

  testWidgets(
    'Chinese localization renders cleanly without missing translations or overflow',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(390, 840));
      addTearDown(() => tester.binding.setSurfaceSize(null));

      final backend = _SelfExitConflictBackend(
        exitNode: '',
        selfIsExitNode: true,
        exitConflictCleared: 'exit-b',
      );
      addTearDown(backend.dispose);

      await tester.pumpWidget(
        _wrapApp(
          LocalNodeConsole(
            client: backend,
            autoPoll: false,
            capabilities: const {
              NodeCapability.exitNode,
              NodeCapability.nodes,
            },
          ),
          locale: const Locale('zh'),
        ),
      );
      await tester.pumpAndSettle();

      // Live auto-cleared popup in Chinese.
      expect(find.byType(AlertDialog), findsOneWidget);
      expect(find.text('本机已被设为出口节点'), findsOneWidget);
      expect(find.text('原全局出口节点: exit-b'), findsOneWidget);
      expect(find.text('已自动取消外部全局出口'), findsOneWidget);
      expect(find.text('如需改用其他出口节点'), findsOneWidget);
      expect(find.text('知道了'), findsOneWidget);
      expect(tester.takeException(), isNull);

      await tester.tap(find.text('知道了'));
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);

      // Overview banner and Details button in Chinese.
      expect(
        find.text('本机当前已获批作为出口节点，不能同时选择其他全局出口节点。'),
        findsOneWidget,
      );
      expect(find.text('查看说明'), findsOneWidget);

      await tester.ensureVisible(find.text('查看说明'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('查看说明'));
      await tester.pumpAndSettle();

      expect(find.byType(AlertDialog), findsOneWidget);
      expect(find.text('无法同时使用其他出口节点'), findsOneWidget);
      expect(find.text('出口节点互斥保护'), findsOneWidget);
      expect(find.text('如何切换为使用其他出口'), findsOneWidget);
      expect(find.text('知道了'), findsOneWidget);
      expect(tester.takeException(), isNull);

      await tester.tap(find.text('知道了'));
      await tester.pumpAndSettle();
      expect(find.byType(AlertDialog), findsNothing);
      expect(tester.takeException(), isNull);
    },
  );
}
