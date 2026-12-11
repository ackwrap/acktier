import 'package:acktier_app/acktier.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

typedef _ExitCall = ({
  String? exitNode,
  bool? allowLanAccess,
  bool? blockDirectBypass,
  bool? exitNoFallback,
  List<String>? exitBypass,
});

class _ExitProtectionBackend extends LocalNodeBackend {
  _ExitProtectionBackend({
    this.exitNode = 'ccs',
    this.allowLanAccess = true,
    this.blockDirectBypass = false,
    this.exitNoFallback = false,
    List<String> exitBypass = const [],
  }) : _exitBypass = List<String>.from(exitBypass);

  String exitNode;
  bool allowLanAccess;
  bool blockDirectBypass;
  bool exitNoFallback;
  List<String> _exitBypass;
  bool failNextSetExit = false;
  bool authorized = true;
  bool systemTun = true;

  final exitCalls = <_ExitCall>[];
  final runtimeConfigUpdates = <Json>[];

  List<String> get exitBypass => List.unmodifiable(_exitBypass);

  @override
  Future<Json> status() async => {
    'state': authorized ? 'Running' : 'WaitingForControl',
    'networkAuthorized': authorized,
    'systemTUN': systemTun,
    'exitSystemRoutes': systemTun && exitNode.isNotEmpty,
    'selfName': 'desktop-node',
    'ipv4': '10.77.77.8',
    'exitNode': exitNode,
    'allowLanAccess': allowLanAccess,
    'blockDirectBypass': blockDirectBypass,
    'exitNoFallback': exitNoFallback,
    if (_exitBypass.isNotEmpty) 'exitBypass': List<String>.from(_exitBypass),
    'peers': [
      {
        'name': 'ccs',
        'ipv4': '10.77.77.5',
        'online': true,
        'approvedRoutes': ['0.0.0.0/0'],
      },
      {
        'name': 'jp-exit',
        'ipv4': '10.77.77.6',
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
    exitCalls.add((
      exitNode: exitNode,
      allowLanAccess: allowLanAccess,
      blockDirectBypass: blockDirectBypass,
      exitNoFallback: exitNoFallback,
      exitBypass: exitBypass,
    ));
    if (failNextSetExit) {
      failNextSetExit = false;
      throw const AppFailure('local_api_error', 'exit protection write failed');
    }
    if (exitNode != null) this.exitNode = exitNode;
    if (allowLanAccess != null) this.allowLanAccess = allowLanAccess;
    if (blockDirectBypass != null) this.blockDirectBypass = blockDirectBypass;
    if (exitNoFallback != null) this.exitNoFallback = exitNoFallback;
    if (exitBypass != null) _exitBypass = List<String>.from(exitBypass);
  }

  @override
  Future<void> setExitProtection(String expectedExit, {
    required bool blockDirectBypass, required bool exitNoFallback,
  }) async {
    exitCalls.add((exitNode: expectedExit, allowLanAccess: null,
      blockDirectBypass: blockDirectBypass, exitNoFallback: exitNoFallback, exitBypass: null));
    if (exitNode != expectedExit || failNextSetExit) {
      throw const AppFailure('local_api_error', 'exit protection write failed');
    }
    this.blockDirectBypass = blockDirectBypass;
    this.exitNoFallback = exitNoFallback;
  }

  @override
  Future<void> updateRuntimeConfig(Json body) async {
    runtimeConfigUpdates.add(Map<String, dynamic>.from(body));
  }
}

class _ExitProtectionRuntime
    implements LocalNodeRuntime, DesktopConfigRuntime {
  _ExitProtectionRuntime(
    this.client, {
    DesktopNodeConfig initialConfig = const DesktopNodeConfig(),
  }) : _nodeConfig = initialConfig;

  @override
  final _ExitProtectionBackend client;

  DesktopNodeConfig _nodeConfig;
  final savedConfigs = <DesktopNodeConfig>[];
  bool readOnly = false;

  @override
  DesktopNodeConfig get nodeConfig => _nodeConfig;

  @override
  void saveNodeConfig(DesktopNodeConfig config) {
    if (readOnly) throw StateError('Desktop settings are read-only');
    _nodeConfig = config;
    savedConfigs.add(config);
  }

  @override
  Future<void> deleteEnrollment({TrustedNodeIdentity? trusted}) async {}

  @override
  bool get targetsLocalDaemon => true;

  @override
  String get activeEndpoint => 'http://127.0.0.1:41920';

  @override
  bool get isKernelIpc => false;

  @override
  String get endpointSetting => 'auto';

  @override
  String get executable => 'acktierd';

  @override
  bool matchesService(DaemonServiceStatus? status) => false;

  @override
  Future<LocalNodeRuntimeStatus> inspect() async =>
      (service: null, enrollment: null);

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

Widget _wrapConsole(
  _ExitProtectionRuntime runtime, {
  Key? key,
  Locale locale = const Locale('en'),
  TargetPlatform platform = TargetPlatform.windows,
}) {
  return MaterialApp(
    locale: locale,
    localizationsDelegates: GlobalMaterialLocalizations.delegates,
    supportedLocales: const [Locale('en'), Locale('zh')],
    theme: ackTierTheme(Brightness.dark, platform: platform),
    home: LocalNodeConsole(
      key: key,
      client: runtime.client,
      runtime: runtime,
      autoPoll: false,
      capabilities: const {NodeCapability.exitNode, NodeCapability.nodes},
    ),
  );
}

Future<void> _openProtectionMenu(WidgetTester tester) async {
  final finder = find.byKey(const ValueKey('exit-protection-select'));
  await tester.ensureVisible(finder);
  await tester.pumpAndSettle();
  await tester.tap(finder);
  await tester.pumpAndSettle();
}

Future<void> _selectMenuOption(WidgetTester tester, String label) async {
  final option = find
      .descendant(
        of: find.byType(MenuItemButton),
        matching: find.text(label),
      )
      .hitTestable();
  await tester.tap(option.last);
  await tester.pumpAndSettle();
}

Future<void> _selectExitNode(WidgetTester tester, String label) async {
  final select = find.byType(CockpitSelectField<String>);
  await tester.ensureVisible(select);
  await tester.pumpAndSettle();
  await tester.tap(select);
  await tester.pumpAndSettle();
  final option = find
      .descendant(
        of: find.byType(MenuItemButton),
        matching: find.textContaining(label),
      )
      .hitTestable();
  await tester.tap(option.last);
  await tester.pumpAndSettle();
}

void main() {
  test('legacy 4 boolean combinations map into the 3 protection tiers', () {
    expect(
      exitProtectionFromFlags(blockDirectBypass: false, exitNoFallback: false),
      ExitProtectionLevel.off,
    );
    expect(
      exitProtectionFromFlags(blockDirectBypass: true, exitNoFallback: false),
      ExitProtectionLevel.runtimeOnly,
    );
    expect(
      exitProtectionFromFlags(blockDirectBypass: false, exitNoFallback: true),
      ExitProtectionLevel.strictNoFallback,
    );
    expect(
      exitProtectionFromFlags(blockDirectBypass: true, exitNoFallback: true),
      ExitProtectionLevel.strictNoFallback,
    );
  });

  testWidgets('all 4 legacy flag combinations render the expected tier in UI', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1360, 960));
    addTearDown(() => tester.binding.setSurfaceSize(null));

    const cases = [
      (false, false, 'Off'),
      (true, false, 'Block bypass while connected'),
      (false, true, 'Block bypass and block direct fallback'),
      (true, true, 'Block bypass and block direct fallback'),
    ];

    for (final (block, noFallback, expectedLabel) in cases) {
      final backend = _ExitProtectionBackend(
        exitNode: 'ccs',
        blockDirectBypass: block,
        exitNoFallback: noFallback,
      );
      final runtime = _ExitProtectionRuntime(backend);
      await tester.pumpWidget(
        _wrapConsole(runtime, key: ValueKey('$block-$noFallback')),
      );
      await tester.pumpAndSettle();

      final select = find.byKey(const ValueKey('exit-protection-select'));
      expect(select, findsOneWidget);
      expect(
        find.descendant(of: select, matching: find.text(expectedLabel)),
        findsOneWidget,
      );
    }
  });

  testWidgets(
    'switching all 3 tiers sends ONE atomic request with both booleans and preserves exitBypass',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1360, 960));
      addTearDown(() => tester.binding.setSurfaceSize(null));

      final backend = _ExitProtectionBackend(
        exitNode: 'ccs',
        allowLanAccess: true,
        exitBypass: const ['192.168.50.0/24'],
      );
      final runtime = _ExitProtectionRuntime(backend);
      await tester.pumpWidget(_wrapConsole(runtime));
      await tester.pumpAndSettle();

      // Old Overview checkbox is gone; unified selector is present.
      expect(find.text('Block direct bypass'), findsNothing);
      expect(find.text('Exit protection'), findsOneWidget);

      // 1) Off -> RuntimeOnly
      await _openProtectionMenu(tester);
      await _selectMenuOption(tester, 'Block bypass while connected');
      expect(backend.exitCalls, hasLength(1));
      expect(backend.exitCalls.last.exitNode, 'ccs');
      expect(backend.exitCalls.last.allowLanAccess, isNull);
      expect(backend.exitCalls.last.blockDirectBypass, isTrue);
      expect(backend.exitCalls.last.exitNoFallback, isFalse);
      expect(backend.exitCalls.last.exitBypass, isNull);
      expect(backend.exitBypass, ['192.168.50.0/24']);
      expect(backend.blockDirectBypass, isTrue);
      expect(backend.exitNoFallback, isFalse);

      // 2) RuntimeOnly -> StrictNoFallback (confirm dialog required)
      await _openProtectionMenu(tester);
      await _selectMenuOption(tester, 'Block bypass and block direct fallback');
      expect(
        find.text('Enable "Block bypass and block direct fallback"?'),
        findsOneWidget,
      );
      expect(find.text('Current global exit node: ccs'), findsOneWidget);
      expect(find.textContaining('Local LAN: Allowed'), findsOneWidget);
      expect(
        find.textContaining('Direct bypass (IP/CIDR): 192.168.50.0/24'),
        findsOneWidget,
      );
      expect(
        find.textContaining('Loopback (localhost) and AckTier encrypted underlay'),
        findsOneWidget,
      );
      expect(find.text('How to disarm protection'), findsOneWidget);

      // Cancel sends zero requests and leaves selector at RuntimeOnly.
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();
      expect(backend.exitCalls, hasLength(1));
      expect(
        find.descendant(
          of: find.byKey(const ValueKey('exit-protection-select')),
          matching: find.text('Block bypass while connected'),
        ),
        findsOneWidget,
      );

      // Confirm enables StrictNoFallback with ONE atomic request.
      await _openProtectionMenu(tester);
      await _selectMenuOption(tester, 'Block bypass and block direct fallback');
      await tester.tap(find.text('Confirm enable'));
      await tester.pumpAndSettle();
      expect(backend.exitCalls, hasLength(2));
      expect(backend.exitCalls.last.exitNode, 'ccs');
      expect(backend.exitCalls.last.blockDirectBypass, isTrue);
      expect(backend.exitCalls.last.exitNoFallback, isTrue);
      expect(backend.exitCalls.last.exitBypass, isNull);
      expect(backend.blockDirectBypass, isTrue);
      expect(backend.exitNoFallback, isTrue);

      // 3) StrictNoFallback -> Off disarms directly without modal and keeps exit.
      await _openProtectionMenu(tester);
      await _selectMenuOption(tester, 'Off');
      expect(
        find.text('Enable "Block bypass and block direct fallback"?'),
        findsNothing,
      );
      expect(backend.exitCalls, hasLength(3));
      expect(backend.exitCalls.last.exitNode, 'ccs');
      expect(backend.exitCalls.last.blockDirectBypass, isFalse);
      expect(backend.exitCalls.last.exitNoFallback, isFalse);
      expect(backend.exitNode, 'ccs');
      expect(backend.blockDirectBypass, isFalse);
      expect(backend.exitNoFallback, isFalse);
      expect(runtime.savedConfigs, isEmpty);
    },
  );

  testWidgets(
    'without a global exit node, highest tier is disabled and cannot be armed',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1360, 960));
      addTearDown(() => tester.binding.setSurfaceSize(null));

      final backend = _ExitProtectionBackend(exitNode: '');
      final runtime = _ExitProtectionRuntime(backend);
      await tester.pumpWidget(_wrapConsole(runtime));
      await tester.pumpAndSettle();

      await _openProtectionMenu(tester);
      expect(find.text('Select a global exit node first'), findsOneWidget);

      final strictButton = find.ancestor(
        of: find.text('Block bypass and block direct fallback'),
        matching: find.byType(MenuItemButton),
      );
      expect(tester.widget<MenuItemButton>(strictButton).onPressed, isNull);

      await tester.tap(strictButton, warnIfMissed: false);
      await tester.pumpAndSettle();
      expect(
        find.text('Enable "Block bypass and block direct fallback"?'),
        findsNothing,
      );
      expect(backend.exitCalls, isEmpty);
    },
  );

  testWidgets(
    'changing or clearing exit node while confirm dialog is open aborts without sending request',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1360, 960));
      addTearDown(() => tester.binding.setSurfaceSize(null));

      for (final mutatedExit in ['jp-exit', '']) {
        var calls = 0;
        var currentStatus = <String, dynamic>{
          'state': 'Running',
          'networkAuthorized': true,
          'ipv4': '10.77.77.8',
          'exitNode': 'ccs',
          'exitSystemRoutes': true,
          'allowLanAccess': false,
          'blockDirectBypass': false,
          'exitNoFallback': false,
          'peers': [
            {
              'name': 'ccs',
              'ipv4': '10.77.77.5',
              'online': true,
              'approvedRoutes': ['0.0.0.0/0'],
            },
            {
              'name': 'jp-exit',
              'ipv4': '10.77.77.6',
              'online': true,
              'approvedRoutes': ['0.0.0.0/0'],
            },
          ],
        };

        Widget buildOverview() => MaterialApp(
          theme: ackTierTheme(Brightness.dark, platform: TargetPlatform.windows),
          home: Scaffold(
            body: LocalNodeOverview(
              status: Map<String, dynamic>.from(currentStatus),
              rxSeries: const [],
              txSeries: const [],
              events: const [],
              busy: false,
              apiUrl: 'http://127.0.0.1:41920',
              onRefresh: () {},
              onApplyExitNode:
                  (_, _, _, {blockL2Outbound, settingsOnly = false, bypassDomains, bypassDns}) async {},
              onChangeExitProtection: (level, {expectedExitNode}) async {
                calls++;
              },
            ),
          ),
        );

        await tester.pumpWidget(buildOverview());
        await tester.pumpAndSettle();

        await _openProtectionMenu(tester);
        await _selectMenuOption(
          tester,
          'Block bypass and block direct fallback',
        );
        expect(
          find.text('Enable "Block bypass and block direct fallback"?'),
          findsOneWidget,
        );
        expect(find.textContaining('Local LAN: Blocked'), findsOneWidget);
        expect(
          find.textContaining('Direct bypass (IP/CIDR): None configured'),
          findsOneWidget,
        );

        // Mutate live status exit node while the confirm dialog is still open.
        currentStatus = {
          ...currentStatus,
          'exitNode': mutatedExit,
        };
        await tester.pumpWidget(buildOverview());
        await tester.pump();

        // User confirms the stale modal -> must refuse and send ZERO requests.
        await tester.tap(find.text('Confirm enable'));
        await tester.pumpAndSettle();

        expect(calls, 0);
        expect(
          find.text(
            'The global exit node changed while confirming; exit protection was not enabled.',
          ),
          findsOneWidget,
        );
      }
    },
  );

  testWidgets(
    'save failure shows error, avoids success notice, keeps config and selector synced to server',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1360, 960));
      addTearDown(() => tester.binding.setSurfaceSize(null));

      final backend = _ExitProtectionBackend(exitNode: 'ccs');
      backend.failNextSetExit = true;
      final runtime = _ExitProtectionRuntime(backend);
      await tester.pumpWidget(_wrapConsole(runtime));
      await tester.pumpAndSettle();

      await _openProtectionMenu(tester);
      await _selectMenuOption(tester, 'Block bypass while connected');

      expect(backend.exitCalls, hasLength(1));
      expect(find.text('exit protection write failed'), findsWidgets);
      expect(find.text('Exit protection updated'), findsNothing);
      expect(runtime.savedConfigs, isEmpty);
      expect(runtime.nodeConfig.blockDirectBypass, isFalse);
      expect(runtime.nodeConfig.exitNoFallback, isFalse);
      expect(
        find.descendant(
          of: find.byKey(const ValueKey('exit-protection-select')),
          matching: find.text('Off'),
        ),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    'clearing exit node clears exitNoFallback, persists false across reopen, and Config tab omits duplicate switches and stale flags',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1360, 1100));
      addTearDown(() => tester.binding.setSurfaceSize(null));

      final backend = _ExitProtectionBackend(
        exitNode: 'ccs',
        blockDirectBypass: true,
        exitNoFallback: true,
      );
      final runtime = _ExitProtectionRuntime(
        backend,
        initialConfig: const DesktopNodeConfig(
          blockDirectBypass: true,
          exitNoFallback: true,
        ),
      );

      await tester.pumpWidget(
        _wrapConsole(runtime, key: const ValueKey('session-1')),
      );
      await tester.pumpAndSettle();

      // Switch to Config tab and verify duplicate switches are removed and
      // saving unrelated config does not send blockDirectBypass/exitNoFallback.
      await tester.tap(find.text('Config'));
      await tester.pumpAndSettle();
      expect(find.text('Block direct bypass (keep LAN)'), findsNothing);
      expect(find.text('Block fallback to direct Internet'), findsNothing);

      await tester.tap(find.text('Enable UPnP / NAT-PMP mapping'));
      await tester.pumpAndSettle();
      final saveApply = find.text('Save & apply');
      await tester.ensureVisible(saveApply);
      await tester.tap(saveApply);
      await tester.pumpAndSettle();
      expect(backend.runtimeConfigUpdates, hasLength(1));
      expect(
        backend.runtimeConfigUpdates.single.containsKey('blockDirectBypass'),
        isFalse,
      );
      expect(
        backend.runtimeConfigUpdates.single.containsKey('exitNoFallback'),
        isFalse,
      );

      // Return to Overview and clear the global exit node.
      await tester.tap(find.text('Overview'));
      await tester.pumpAndSettle();
      await _selectExitNode(tester, 'Direct / Off');

      expect(backend.exitCalls, hasLength(1));
      expect(backend.exitCalls.single.exitNode, '');
      expect(backend.exitCalls.single.blockDirectBypass, isNull);
      expect(backend.exitCalls.single.exitNoFallback, isFalse);
      expect(runtime.nodeConfig.exitNoFallback, isFalse);
      expect(backend.exitNoFallback, isFalse);

      // Simulate reopening the desktop console after restart: state stays consistent.
      await tester.pumpWidget(
        _wrapConsole(runtime, key: const ValueKey('session-2')),
      );
      await tester.pumpAndSettle();
      expect(runtime.nodeConfig.exitNoFallback, isFalse);
      expect(
        find.descendant(
          of: find.byKey(const ValueKey('exit-protection-select')),
          matching: find.text('Block bypass while connected'),
        ),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    'waiting for control keeps disarm and clear available with read-only desktop settings',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1360, 960));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final backend = _ExitProtectionBackend(blockDirectBypass: true, exitNoFallback: true)
        ..authorized = false;
      final runtime = _ExitProtectionRuntime(backend)..readOnly = true;
      await tester.pumpWidget(_wrapConsole(runtime));
      await tester.pumpAndSettle();
      await _openProtectionMenu(tester);
      await _selectMenuOption(tester, 'Off');
      expect(backend.exitNode, 'ccs');
      expect(backend.exitNoFallback, isFalse);
      await _selectExitNode(tester, 'Direct / Off');
      expect(backend.exitNode, isEmpty);
      expect(runtime.savedConfigs, isEmpty);
    },
  );

  testWidgets(
    'memory TUN reports saved runtime policy without claiming system protection',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1360, 960));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final backend = _ExitProtectionBackend()..systemTun = false;
      await tester.pumpWidget(_wrapConsole(_ExitProtectionRuntime(backend)));
      await tester.pumpAndSettle();
      await _openProtectionMenu(tester);
      expect(find.text('Strict protection requires active system exit routes.'), findsOneWidget);
      await _selectMenuOption(tester, 'Block bypass while connected');
      expect(find.text('Exit protection saved; system exit routes are inactive.'), findsOneWidget);
      expect(find.text('Exit protection updated'), findsNothing);
    },
  );

  testWidgets(
    'narrow viewport renders without overflow and Chinese/English copy renders cleanly',
    (tester) async {
      for (final (locale, expectedLabel, expectedTier, expectedHint) in const [
        (
          Locale('en'),
          'Exit protection',
          'Off',
          'Select a global exit node first',
        ),
        (Locale('zh'), '出口保护', '关闭', '请先选择全局出口节点'),
      ]) {
        await tester.binding.setSurfaceSize(const Size(390, 840));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final backend = _ExitProtectionBackend(exitNode: '');
        final runtime = _ExitProtectionRuntime(backend);
        await tester.pumpWidget(
          _wrapConsole(
            runtime,
            key: ValueKey('narrow-${locale.languageCode}'),
            locale: locale,
          ),
        );
        await tester.pumpAndSettle();

        expect(find.text(expectedLabel), findsOneWidget);
        expect(
          find.descendant(
            of: find.byKey(const ValueKey('exit-protection-select')),
            matching: find.text(expectedTier),
          ),
          findsOneWidget,
        );
        expect(tester.takeException(), isNull);

        await _openProtectionMenu(tester);
        expect(find.text(expectedHint), findsOneWidget);
        expect(tester.takeException(), isNull);
      }
    },
  );
}
