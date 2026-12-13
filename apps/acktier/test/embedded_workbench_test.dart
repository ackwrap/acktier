import 'package:acktier_app/acktier.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

// Immutable, shared with the host and the relay/transport controls.
const _snapshot = <String, dynamic>{
  'state': 'Running',
  'networkAuthorized': true,
  'selfName': 'embedded-desktop',
  'selfNodeKey': 'host-key',
  'ipv4': '10.77.1.1',
  'serverUrl': 'https://mesh.example.test',
  'exitNode': 'edge',
  'exitNodePublicKey': 'edge-key',
  'exitNodeState': 'reachable',
  'exitConflictPending': 'edge',
  'exitConflictCleared': 'edge',
  'exitSystemRoutes': false,
  'exitNodeWarning': 'Host-only exit warning',
  'selfIsExitNode': true,
  'exitUpstream': {'enabled': true},
  'systemTUN': false,
  'activeProtocols': {'udp': '2000', 'tcp': '2001'},
  'peers': <Json>[
    {
      'name': 'edge',
      'ipv4': '10.77.1.2',
      'nodeKey': 'edge-key',
      'nodePublicKey': 'edge-key',
      'online': true,
      'activePath': 'direct-tcp',
      'rttMillis': 12.5,
      'canRelay': true,
      'peerTransport': 'tcp',
      'peerRelay': 'auto',
      'approvedRoutes': ['0.0.0.0/0', '::/0', '192.168.8.0/24'],
    },
    {
      'name': 'branch',
      'ipv4': '10.77.1.3',
      'nodeKey': 'branch-key',
      'nodePublicKey': 'branch-key',
      'online': true,
      'activePath': 'peer-relay',
      'approvedRoutes': ['::/0'],
      'peerTransport': 'auto',
      'peerRelay': 'edge-key',
      'peerRelayHops': <Json>[
        {'peer': 'edge-key', 'protocol': 'auto'},
        {'peer': 'branch-key', 'protocol': 'auto'},
      ],
      'pathHops': <Json>[
        {'from': 'Local', 'to': 'edge', 'toKey': 'edge-key', 'protocol': 'udp'},
        {
          'from': 'edge',
          'to': 'branch',
          'toKey': 'branch-key',
          'protocol': 'tcp',
        },
      ],
    },
  ],
};

class _HostDesktopNode extends LocalNodeBackend {
  int statusCalls = 0;
  int exitReads = 0;
  final pings = <String>[];
  final protocols = <(String, String)>[];
  final relayChanges = <(String, String, List<Json>?)>[];

  @override
  Future<Json> ping(String target, {int timeoutMs = 3000}) async {
    pings.add(target);
    return {'rttMillis': 12.5, 'via': 'direct'};
  }

  @override
  Future<void> setPeerTransport(String peer, String protocol) async {
    protocols.add((peer, protocol));
  }

  @override
  Future<void> setPeerRelay(
    String peer,
    String relay, {
    List<Json>? hops,
  }) async {
    relayChanges.add((peer, relay, hops));
  }

  @override
  Future<Json> exitPublication([Json? config]) async {
    exitReads++;
    return {};
  }

  @override
  Future<Json> internetExits(
    String target, {
    String? id,
    String? expected,
  }) async {
    exitReads++;
    return {'enabled': false, 'choices': <Json>[]};
  }

  @override
  Future<Json> status() async {
    statusCalls++;
    return _snapshot;
  }
}

class _HostMobileNode implements MobileNodeBackend {
  final commands = <String>[];
  bool connected = false;

  Json get status => {
    'ready': true,
    'running': connected,
    'connected': connected,
    'authorized': connected,
    if (connected) 'nodeStatus': _snapshot,
    if (connected)
      'interface': {
        'ipv4': '10.77.1.1/32',
        'routes': ['0.0.0.0/0', '::/0', '192.168.8.0/24'],
      },
  };

  @override
  Future<Json?> invokeStatus(String command, [Object? arguments]) async {
    commands.add(command);
    return status;
  }

  @override
  Future<MobileNodeReply> rpc(String action, [Json payload = const {}]) async {
    throw StateError('Unexpected RPC $action');
  }
}

class _HostVpn implements MobileVpnControl {
  _HostVpn(this.backend);

  final _HostMobileNode backend;
  int connections = 0;

  @override
  Future<Json?> connect() async {
    connections++;
    backend.connected = true;
    return backend.status;
  }

  @override
  Future<Json?> disconnect() async {
    backend.connected = false;
    return backend.status;
  }
}

LocalNodeConfigTab _configPage(
  LocalNodeBackend backend, {
  ValueChanged<DesktopNodeConfig>? onChanged,
}) => LocalNodeConfigTab(
  apiUrl: 'host',
  activeEndpoint: 'host',
  isKernelIpc: false,
  streamingActive: false,
  serviceStatus: null,
  executable: '',
  trustedDir: '',
  trustedIdentity: null,
  status: _snapshot,
  membershipLabel: 'Joined center',
  daemonState: 'Running',
  centerUrl: 'https://mesh.example.test',
  canInstallService: false,
  busy: false,
  showExitInfo: false,
  nodeConfig: const DesktopNodeConfig(
    advertisedRoutes: '0.0.0.0/0, ::/0, 192.168.8.0/24',
  ),
  exitBackend: backend,
  onSetExitUpstream: (_) async => fail('Unexpected upstream update'),
  onRotateExitUpstream: () async => fail('Unexpected upstream rotation'),
  onNodeConfigChanged: onChanged,
  onApplyDaemonSettings: (_, _) {},
  onDetectTrustedDir: (_) {},
  onStartDaemon: null,
  onRestartDaemon: null,
  onServiceAction: (_, _) async {},
  onFinishTrustedSetup: null,
  onJoin: null,
  onDisconnect: null,
  onOpenTrustedNode: (_) {},
  onOpenTrustedPolicy: () {},
);

void _expectNoExit(WidgetTester tester) {
  final exit = RegExp(r'exit|出口|0\.0\.0\.0/0|::/0', caseSensitive: false);
  expect(find.textContaining(exit, findRichText: true), findsNothing);
  for (final tip in tester.widgetList<Tooltip>(find.byType(Tooltip))) {
    expect(tip.message ?? '', isNot(matches(exit)));
  }
  expect(find.byKey(const ValueKey('exit-protection-select')), findsNothing);
  expect(find.byType(ExitUpstreamCard), findsNothing);
}

void main() {
  for (final width in [1920.0, 430.0]) {
    for (final locale in ['en', 'zh']) {
      testWidgets(
        'overview hides recent events without reserving space ($width, $locale)',
        (tester) async {
          await tester.binding.setSurfaceSize(Size(width, 1000));
          addTearDown(() => tester.binding.setSurfaceSize(null));
          final zh = locale == 'zh';
          final exit = find.text(
            zh ? '全局出口与链路设置' : 'Global exit & link settings',
          );
          final topology = find.byKey(const ValueKey('mesh-topology-panel'));
          for (final showExit in [true, false]) {
            await tester.pumpWidget(
              MaterialApp(
                locale: Locale(locale),
                localizationsDelegates: AckTierLocaleScope.delegates,
                supportedLocales: AckTierLocaleScope.supportedLocales,
                theme: ackTierTheme(
                  Brightness.light,
                  platform: TargetPlatform.windows,
                ),
                home: Scaffold(
                  body: AckTierWorkbenchLayout(
                    maxWidth: double.infinity,
                    padding: EdgeInsets.zero,
                    child: LocalNodeOverview(
                      status: const {
                        'state': 'Running',
                        'networkAuthorized': true,
                        'selfName': 'host',
                        'ipv4': '10.77.1.1',
                        'peers': <Json>[],
                      },
                      showExitInfo: showExit,
                      onChangeExitProtection: (_, {expectedExitNode}) async {},
                      showRecentEvents: false,
                      events: const [
                        (
                          badge: 'INFO',
                          message: 'host event',
                          time: '10:00',
                          tone: PillTone.ok,
                        ),
                      ],
                      onOpenLogs: () {},
                      rxSeries: const [],
                      txSeries: const [],
                      busy: false,
                      apiUrl: 'host',
                      onRefresh: () {},
                    ),
                  ),
                ),
              ),
            );
            await tester.pumpAndSettle();
            expect(find.text(zh ? '最近事件' : 'Recent events'), findsNothing);
            expect(find.text(zh ? '查看全部' : 'View all'), findsNothing);
            expect(find.text('host event'), findsNothing);
            expect(exit, showExit ? findsOneWidget : findsNothing);
            final summary = tester.getRect(find.byType(Card).first);
            var bottom = summary.bottom;
            if (showExit) {
              final panel = tester.getRect(
                find.ancestor(of: exit, matching: find.byType(Card)),
              );
              expect(panel.top, bottom + 12);
              expect(panel.width, width);
              bottom = panel.bottom;
            }
            expect(tester.getTopLeft(topology).dy, bottom + 12);
          }
        },
      );

      testWidgets(
        'workbench fits its parent and retains scrolling ($width, $locale)',
        (tester) async {
          // The host window is deliberately wider than either pane.
          await tester.binding.setSurfaceSize(const Size(2120, 1000));
          addTearDown(() => tester.binding.setSurfaceSize(null));
          const pane = ValueKey('host-pane');
          const timestamp = '2026-12-13T12:23:45.123456+08:00';
          final backend = _HostDesktopNode();
          final pages = [
            LocalNodeOverview(
              status: _snapshot,
              showExitInfo: false,
              rxSeries: const [],
              txSeries: const [],
              events: const [],
              onOpenLogs: () {},
              busy: false,
              apiUrl: 'host',
              onRefresh: () {},
            ),
            LocalNodePeersTab(
              status: _snapshot,
              mesh: null,
              client: backend,
              showExitInfo: false,
              onRefresh: () {},
            ),
            LocalNodeDiagnosticsTab(
              status: _snapshot,
              client: backend,
              onRefresh: () {},
            ),
            _configPage(backend),
            LocalNodeLogsTab(
              entries: [
                for (var i = 0; i < 80; i++)
                  (
                    time: timestamp,
                    level: 'INFO',
                    tag: 'daemon',
                    message: 'event $i',
                  ),
              ],
              paused: false,
              onTogglePause: () {},
              onClear: () {},
            ),
          ];
          for (final page in pages) {
            await tester.pumpWidget(
              MaterialApp(
                locale: Locale(locale),
                localizationsDelegates: AckTierLocaleScope.delegates,
                supportedLocales: AckTierLocaleScope.supportedLocales,
                theme: ackTierTheme(
                  Brightness.light,
                  platform: TargetPlatform.windows,
                ),
                home: Scaffold(
                  body: Center(
                    child: SizedBox(
                      key: pane,
                      width: width,
                      height: 800,
                      child: AckTierWorkbenchLayout(
                        maxWidth: double.infinity,
                        padding: EdgeInsets.zero,
                        child: page,
                      ),
                    ),
                  ),
                ),
              ),
            );
            await tester.pumpAndSettle();
            if (page is LocalNodeOverview) {
              expect(
                find.text(locale == 'zh' ? '最近事件' : 'Recent events'),
                findsOneWidget,
              );
              expect(
                find.text(locale == 'zh' ? '查看全部' : 'View all'),
                findsOneWidget,
              );
            }
            final host = tester.getRect(find.byKey(pane));
            final cards = find.byType(Card);
            final bounds = [
              for (var i = 0; i < cards.evaluate().length; i++)
                tester.getRect(cards.at(i)),
            ];
            expect(
              bounds.map((r) => r.left),
              contains(host.left),
              reason: '$page',
            );
            expect(
              bounds.map((r) => r.right),
              contains(host.right),
              reason: '$page',
            );
            expect(bounds.first.top, host.top, reason: '$page');
            if (page is LocalNodeLogsTab) {
              expect(
                find.text(width == 430 ? '12:23:45' : timestamp),
                findsWidgets,
              );
            }
            if (page is LocalNodeConfigTab || page is LocalNodeLogsTab) {
              final list = find.byType(ListView);
              expect(list, findsOneWidget);
              final scroll = tester.state<ScrollableState>(
                find
                    .descendant(of: list, matching: find.byType(Scrollable))
                    .first,
              );
              expect(scroll.position.pixels, 0);
              await tester.drag(list, const Offset(0, -180));
              await tester.pumpAndSettle();
              expect(scroll.position.pixels, greaterThan(0));
              if (page is LocalNodeLogsTab) {
                expect(tester.getRect(cards.first).top, host.top);
                expect(tester.getRect(cards.last).bottom, host.bottom);
              } else {
                expect(tester.getRect(cards.first).top, lessThan(host.top));
              }
            }
          }
        },
      );
    }
  }

  testWidgets('peer KPIs fit two columns in a narrow desktop pane', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1920, 900));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    await tester.pumpWidget(
      MaterialApp(
        theme: ackTierTheme(Brightness.light, platform: TargetPlatform.windows),
        home: Scaffold(
          body: AckTierWorkbenchLayout(
            maxWidth: 340,
            padding: EdgeInsets.zero,
            child: LocalNodePeersTab(
              status: _snapshot,
              mesh: null,
              client: _HostDesktopNode(),
              showExitInfo: false,
              onRefresh: () {},
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    final cards = find.byType(Card);
    final first = tester.getRect(cards.first);
    final second = tester.getRect(cards.at(1));
    expect(second.top, first.top);
    expect(second.left, greaterThan(first.right));
    expect(tester.getRect(cards.at(2)).top, greaterThan(first.bottom));
  });

  testWidgets('standalone defaults and independent workbench overrides', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1920, 900));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final page = LocalNodeOverview(
      status: null,
      rxSeries: const [],
      txSeries: const [],
      events: const [],
      busy: false,
      apiUrl: 'host',
      onRefresh: () {},
    );
    Future<Rect> measure(Widget child) async {
      await tester.pumpWidget(
        MaterialApp(
          theme: ackTierTheme(
            Brightness.light,
            platform: TargetPlatform.windows,
          ),
          home: Scaffold(body: child),
        ),
      );
      await tester.pumpAndSettle();
      return tester.getRect(find.byType(Card).first);
    }

    final original = await measure(page);
    expect(original.width, 1312);
    expect(original.center.dx, 960);
    expect(original.top, 16);
    expect(await measure(AckTierWorkbenchLayout(child: page)), original);
    final wide = await measure(
      AckTierWorkbenchLayout(maxWidth: double.infinity, child: page),
    );
    expect(wide.left, 24);
    expect(wide.right, 1896);
    final inset = await measure(
      AckTierWorkbenchLayout(padding: EdgeInsets.zero, child: page),
    );
    expect(inset.width, original.width);
    expect(inset.top, 0);
    final capped = await measure(
      AckTierWorkbenchLayout(
        maxWidth: 900,
        padding: const EdgeInsets.only(left: 80, top: 6),
        child: page,
      ),
    );
    expect(capped.width, 900);
    expect(capped.center.dx, 1000);
    expect(capped.top, 6);
  });

  testWidgets('embedded desktop works without standalone process management', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1280, 900));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final backend = _HostDesktopNode();
    await tester.pumpWidget(
      MaterialApp(
        home: LocalNodeConsole(
          client: backend,
          autoPoll: false,
          policyBuilder: (_, _) => const Text('Host policy'),
          configBuilder: (_, _) => const Text('Host configuration'),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(backend.statusCalls, 1);
    expect(find.text('Start local daemon'), findsNothing);
    expect(find.text('Global exit node'), findsNothing);
    expect(find.text('Diagnostics'), findsNothing);
    expect(find.text('Logs'), findsNothing);
    await tester.tap(find.text('Config'));
    await tester.pumpAndSettle();
    expect(find.text('Host configuration'), findsOneWidget);
  });

  testWidgets('mobile uses only the injected VPN and hides unsupported tabs', (
    tester,
  ) async {
    final node = _HostMobileNode();
    final vpn = _HostVpn(node);
    await tester.pumpWidget(
      MaterialApp(
        home: MobileNodePage(backend: node, vpn: vpn, capabilities: const {}),
      ),
    );
    await tester.pumpAndSettle();

    expect(vpn.connections, 0);
    expect(find.byType(NavigationBar), findsNothing);
    expect(find.text('Join network'), findsNothing);
    expect(find.text('Center administration'), findsNothing);
    await tester.tap(find.widgetWithText(FilledButton, 'Connect VPN'));
    await tester.pumpAndSettle();

    expect(vpn.connections, 1);
    expect(node.commands, everyElement('status'));
    expect(find.text('Disconnect'), findsOneWidget);

    await tester.pumpWidget(
      MaterialApp(
        home: MobileNodePage(
          backend: node,
          vpn: vpn,
          capabilities: const {NodeCapability.ping},
          logsBuilder: (_, _) => const Text('Host logs'),
        ),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Diagnostics'));
    await tester.pumpAndSettle();
    expect(find.text('Peer ping'), findsOneWidget);
    expect(find.text('Run NetCheck'), findsNothing);
    expect(find.text('Roam refresh'), findsNothing);
    await tester.tap(find.text('Logs'));
    await tester.pumpAndSettle();
    expect(find.text('Host logs'), findsOneWidget);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  test('public library exports desktop node config types', () {
    const config = DesktopNodeConfig(mtu: 1400, relayMode: 'on');
    expect(DesktopNodeConfig.fromJson(config.toJson()).mtu, 1400);
    expect(config.toDaemonOptions()['relay-mode'], 'on');
    expect(DesktopConfigRuntime, isNotNull);
  });

  for (final locale in ['en', 'zh']) {
    for (final width in [430.0, 1280.0]) {
      testWidgets(
        'hide all exit UI, retain peer operations ($locale, $width)',
        (tester) async {
          await tester.binding.setSurfaceSize(Size(width, 960));
          addTearDown(() => tester.binding.setSurfaceSize(null));
          final backend = _HostDesktopNode();
          final zh = locale == 'zh';
          Future<void> mount(Widget page, {bool mobile = false}) async {
            await tester.pumpWidget(
              MaterialApp(
                theme: ackTierTheme(
                  Brightness.light,
                  platform: mobile
                      ? TargetPlatform.android
                      : TargetPlatform.linux,
                ),
                locale: Locale(locale),
                supportedLocales: const [Locale('en'), Locale('zh')],
                localizationsDelegates: GlobalMaterialLocalizations.delegates,
                home: Scaffold(body: page),
              ),
            );
            await tester.pumpAndSettle();
            expect(find.byType(AlertDialog), findsNothing);
            _expectNoExit(tester);
          }

          Future<void> tap(Finder target) async {
            await tester.ensureVisible(target);
            await tester.pumpAndSettle();
            await tester.tap(target);
            await tester.pumpAndSettle();
          }

          await mount(
            LocalNodeOverview(
              status: _snapshot,
              showExitInfo: false,
              rxSeries: const [],
              txSeries: const [],
              events: const [],
              busy: false,
              apiUrl: 'host',
              onRefresh: () {},
              onPing: backend.ping,
              onInstallSystemService: () {},
              exitBackend: backend,
              onApplyExitNode: (
                _,
                _,
                _, {
                settingsOnly = false,
                bypassDomains,
                bypassDns,
              }) async => fail('Unexpected exit change'),
              onChangeExitProtection: (_, {expectedExitNode}) async =>
                  fail('Unexpected exit protection'),
            ),
          );
          final graph = find.byKey(
            ValueKey(
              width < 880 ? 'mesh-topology-node-list' : 'mesh-topology-canvas',
            ),
          );
          await tap(find.descendant(of: graph, matching: find.text('edge')));
          final details = find.byKey(const ValueKey('mesh-topology-detail'));
          expect(
            find.descendant(of: details, matching: find.text('edge')),
            findsOneWidget,
          );
          _expectNoExit(tester);
          await tap(find.text(zh ? 'Ping 探测' : 'Ping probe'));
          expect(backend.pings, ['10.77.1.2']);

          await mount(
            LocalNodePeersTab(
              status: _snapshot,
              mesh: null,
              client: backend,
              showExitInfo: false,
              onRefresh: () {},
              onSetExitNode: (_) async => fail('Unexpected peer exit'),
            ),
          );
          expect(find.text(zh ? '可中继' : 'Can relay'), findsOneWidget);
          expect(find.byTooltip('192.168.8.0/24'), findsOneWidget);
          if (width < 880) expect(find.text('192.168.8.0/24'), findsOneWidget);
          await tap(
            find.descendant(
              of: find.byKey(const ValueKey('edge-key')),
              matching: find.text('Ping'),
            ),
          );
          expect(backend.pings, ['10.77.1.2', '10.77.1.2']);
          await tap(find.byKey(const ValueKey('peer-transport')));
          _expectNoExit(tester);
          await tap(find.text('UDP').last);
          expect(backend.protocols, [('edge-key', 'udp')]);
          await tap(
            find.descendant(
              of: find.byKey(const ValueKey('branch-key')),
              matching: find.text(zh ? '线路设置' : 'Path settings'),
            ),
          );
          expect(
            find.byKey(const ValueKey('peer-relay-branch-key')),
            findsOneWidget,
          );
          _expectNoExit(tester);
          await tap(
            find.descendant(
              of: find.byKey(const ValueKey('peer-hop-proto-1')),
              matching: find.text('Hysteria2'),
            ),
          );
          expect(backend.relayChanges.single.$1, 'branch-key');
          expect(backend.relayChanges.single.$2, 'edge-key');
          expect(backend.relayChanges.single.$3, [
            {'peer': 'edge-key', 'protocol': 'auto'},
            {'peer': 'branch-key', 'protocol': 'hy2'},
          ]);
          await tap(find.byIcon(Icons.close));
          expect(backend.exitReads, 0);

          final mobile = _HostMobileNode()..connected = true;
          await mount(
            MobileNodePage(backend: mobile, showExitInfo: false),
            mobile: true,
          );
          expect(find.text(zh ? '1 个子网' : '1 subnets'), findsOneWidget);
          await tap(find.text(zh ? '节点' : 'Nodes'));
          expect(find.byTooltip('192.168.8.0/24'), findsOneWidget);
          _expectNoExit(tester);
          expect(mobile.commands, everyElement('status'));
          await tester.pumpWidget(const SizedBox.shrink());
        },
      );
    }
  }

  testWidgets('console hides exits even when the backend supports them', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1280, 900));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final backend = _HostDesktopNode();
    await tester.pumpWidget(
      MaterialApp(
        home: LocalNodeConsole(
          client: backend,
          autoPoll: false,
          capabilities: const {NodeCapability.nodes, NodeCapability.exitNode},
          showExitInfo: false,
        ),
      ),
    );
    await tester.pumpAndSettle();
    _expectNoExit(tester);
    expect(find.byType(AlertDialog), findsNothing);
    expect(find.text('Config'), findsNothing);
    await tester.tap(find.text('Nodes'));
    await tester.pumpAndSettle();
    _expectNoExit(tester);
    expect(find.byTooltip('192.168.8.0/24'), findsOneWidget);
    expect(backend.exitReads, 0);
  });

  testWidgets('config preserves hidden routes while editing subnets', (
    tester,
  ) async {
    final backend = _HostDesktopNode();
    DesktopNodeConfig? changed;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: _configPage(backend, onChanged: (config) => changed = config),
        ),
      ),
    );
    await tester.pumpAndSettle();
    _expectNoExit(tester);
    final field = find.widgetWithText(CockpitField, 'Advertised routes (CIDR)');
    expect(
      tester.widget<CockpitField>(field).controller?.text,
      '192.168.8.0/24',
    );
    await tester.enterText(field, '192.168.9.0/24');
    await tester.pumpAndSettle();
    expect(changed?.advertisedRoutes, '0.0.0.0/0, ::/0, 192.168.9.0/24');
    _expectNoExit(tester);
    expect(backend.exitReads, 0);
  });

  for (final (locale, width) in [('en', 1280.0), ('zh', 440.0)]) {
    testWidgets('individual pages gate local exits ($locale)', (tester) async {
      await tester.binding.setSurfaceSize(Size(width, 880));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final backend = _HostDesktopNode();
      final status = await backend.status();
      Widget host(Widget page) => MaterialApp(
        locale: Locale(locale),
        supportedLocales: const [Locale('en'), Locale('zh')],
        localizationsDelegates: GlobalMaterialLocalizations.delegates,
        home: Scaffold(body: page),
      );
      Widget overview({bool allowed = true}) => host(
        LocalNodeOverview(
          status: status,
          rxSeries: const [],
          txSeries: const [],
          events: const [],
          busy: false,
          apiUrl: 'host',
          onRefresh: () {},
          showExitControls: allowed,
          exitBackend: backend,
        ),
      );

      await tester.pumpWidget(overview(allowed: false));
      await tester.pumpAndSettle();
      expect(find.byType(AlertDialog), findsNothing);
      expect(find.text('Host-only exit warning'), findsNothing);
      expect(backend.exitReads, 0);

      await tester.pumpWidget(
        host(
          LocalNodePeersTab(
            status: status,
            mesh: null,
            client: backend,
            onRefresh: () {},
            capabilities: const {NodeCapability.nodes, NodeCapability.ping},
            onSetExitNode: (_) async => fail('Disabled exit callback invoked'),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.text('Host-only exit warning'), findsNothing);
      expect(find.byType(AlertDialog), findsNothing);
      expect(find.text('edge'), findsWidgets);
      expect(find.text('Ping'), findsWidgets);
      expect(find.text(locale == 'zh' ? '可做出口' : 'Exit capable'), findsWidgets);
      expect(
        find.text(locale == 'zh' ? '已选出口' : 'Selected exit'),
        findsNothing,
      );
      expect(find.text(locale == 'zh' ? '重试出口' : 'Retry exit'), findsNothing);

      // Standalone defaults still surface the conflict, with the same snapshot.
      await tester.pumpWidget(overview());
      await tester.pumpAndSettle();
      expect(find.byType(AlertDialog), findsOneWidget);
      expect(tester.takeException(), isNull);
    });
  }
}
