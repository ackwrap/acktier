import 'dart:async';
import 'dart:io';

import 'package:acktier_app/acktier.dart';
import 'package:acktier_app/main.dart';
import 'package:acktier_app/src/services/center.dart';
import 'package:acktier_app/src/services/desktop_settings.dart';
import 'package:acktier_app/src/services/local_node.dart';
import 'package:acktier_app/src/services/managed.dart';
import 'package:acktier_app/src/ui/center_pages.dart';
import 'package:acktier_app/src/ui/standalone_local_node_console.dart';
import 'package:acktier_app/src/ui/policy_acl_helpers.dart';
import 'package:acktier_app/src/ui/policy_studio.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

class _StudioFakeClient extends CenterClient {
  _StudioFakeClient() : super(Uri.parse('http://127.0.0.1:1'), language: 'en');

  int previewCalls = 0;

  @override
  Future<Object?> call(
    String method,
    String path, {
    Json? body,
    Map<String, String>? query,
  }) async {
    if (path == '/overview') {
      return {
        'counts': {
          'members': 4,
          'membersOnline': 3,
          'requests': 1,
          'keysActive': 2,
        },
        'authorization': {
          'version': 7,
          'expired': false,
          'expiresAt': '2027-01-01T00:00:00Z',
        },
        'relay': {'bytes': 2097152, 'clients': 2, 'frames': 512},
        'revision': 14,
        'topology': {
          'nodes': [
            {'key': 'a', 'name': 'edge-hk', 'online': true, 'ip': '10.77.0.2'},
            {'key': 'b', 'name': 'exit-jp', 'online': true, 'ip': '10.77.0.5'},
          ],
          'links': [
            {'a': 'a', 'b': 'b', 'proto': 'hy2', 'rttMs': 31.5},
          ],
        },
        'recentAudit': [
          {
            'at': '2026-12-01T10:00:00Z',
            'action': 'authorization.managed_publish',
            'result': 'success',
          },
        ],
      };
    }
    if (path == '/drafts/d1/preview-access' && method == 'POST') {
      previewCalls++;
      return {'allowed': true, 'activeAllowed': false, 'matchedRule': '#1'};
    }
    return {'items': <Json>[], 'total': 0};
  }
}

class _Harness extends StatefulWidget {
  const _Harness({required this.child});

  final Widget child;

  @override
  State<_Harness> createState() => _HarnessState();
}

class _HarnessState extends State<_Harness> {
  ThemeMode _themeMode = ThemeMode.light;
  Locale? _locale = const Locale('en');

  @override
  Widget build(BuildContext context) => MaterialApp(
    theme: ackTierTheme(Brightness.light, platform: TargetPlatform.windows),
    darkTheme: ackTierTheme(Brightness.dark, platform: TargetPlatform.windows),
    themeMode: _themeMode,
    locale: _locale,
    localizationsDelegates: GlobalMaterialLocalizations.delegates,
    supportedLocales: const [Locale('en'), Locale('zh')],
    builder: (_, child) => AppAppearance(
      setTheme: (mode) => setState(() => _themeMode = mode),
      setLocale: (loc) => setState(() => _locale = loc),
      child: child!,
    ),
    home: widget.child,
  );
}

void main() {
  test('ACL helpers format IPv6 brackets and ICMP wildcard ports', () {
    expect(formatDstToken('2001:db8::1', '443', 'tcp'), '[2001:db8::1]:443');
    expect(formatDstToken('10.77.0.5', '80,443', 'icmp'), '10.77.0.5:*');
    expect(formatDstToken('10.77.0.5', '22', 'icmpv6'), '10.77.0.5:*');
    expect(parseDstToken('[2001:db8::1]:443'), (
      host: '2001:db8::1',
      ports: '443',
    ));
    expect(parseDstToken('tag:gateway:22,443'), (
      host: 'tag:gateway',
      ports: '22,443',
    ));
  });

  testWidgets(
    'single target-state theme toggle and settings language switch work',
    (tester) async {
      final client = _StudioFakeClient();
      addTearDown(client.close);
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.binding.setSurfaceSize(const Size(1024, 800));
      await tester.pumpWidget(
        _Harness(
          child: CenterConsole(
            client: client,
            session: const CenterSession(true, SigningMode.managed),
            signOut: () {},
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('Dark theme'), findsOneWidget);
      expect(find.text('Light theme'), findsNothing);
      await tester.tap(find.text('Dark theme'));
      await tester.pumpAndSettle();

      expect(find.text('Light theme'), findsOneWidget);
      expect(find.text('Dark theme'), findsNothing);

      // Open Settings & security dialog and switch to Simplified Chinese
      await tester.tap(find.byIcon(Icons.tune_rounded));
      await tester.pumpAndSettle();
      expect(find.text('Settings & security'), findsOneWidget);
      await tester.tap(find.text('简体中文'));
      await tester.pumpAndSettle();

      expect(find.text('设置与安全'), findsOneWidget);
      await tester.tap(find.text('关闭'));
      await tester.pumpAndSettle();
      expect(find.text('概览'), findsOneWidget);
      expect(find.text('亮色主题'), findsOneWidget);
      await tester.tap(find.text('亮色主题'));
      await tester.pumpAndSettle();
      expect(find.text('暗色主题'), findsOneWidget);
      expect(tester.takeException(), isNull);
    },
  );

  testWidgets('desktop restores the selected language in a new app instance', (
    tester,
  ) async {
    final directory = Directory.systemTemp.createTempSync('acktier-language-');
    addTearDown(() => directory.deleteSync(recursive: true));
    final file = File.fromUri(directory.uri.resolve('desktop-settings.json'));
    final local = _OfflineLocalNodeClient();
    addTearDown(local.close);
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final platform = tester.binding.platformDispatcher;
    platform.localeTestValue = const Locale('en');
    addTearDown(platform.clearLocaleTestValue);
    await tester.binding.setSurfaceSize(const Size(1280, 900));

    Future<void> openApp() async {
      await tester.pumpWidget(
        AckTierApp(
          desktopSettings: DesktopSettings(file: file),
          home: StandaloneLocalNodeConsole(
            client: local,
            autoPoll: false,
            detectTrustedOnDisk: false,
          ),
        ),
      );
      await tester.pumpAndSettle();
    }

    await openApp();
    await tester.tap(find.text('Config'));
    await tester.pumpAndSettle();
    final chinese = find.text('简体中文');
    await tester.ensureVisible(chinese);
    await tester.pumpAndSettle();
    await tester.tap(chinese.hitTestable());
    await tester.pumpAndSettle();
    expect(find.text('概览'), findsOneWidget);

    await tester.pumpWidget(const SizedBox.shrink());
    await openApp();
    expect(find.text('概览'), findsOneWidget);
    expect(DesktopSettings(file: file).language, 'zh');
    expect(tester.takeException(), isNull);
  });

  testWidgets(
    'overview renders without overflow at medium (1024) and wide (1440) widths',
    (tester) async {
      final client = _StudioFakeClient();
      addTearDown(client.close);
      addTearDown(() => tester.binding.setSurfaceSize(null));

      await tester.binding.setSurfaceSize(const Size(1024, 820));
      await tester.pumpWidget(
        _Harness(
          child: CenterConsole(
            client: client,
            session: const CenterSession(true, SigningMode.managed),
            signOut: () {},
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.text('Signed'), findsOneWidget);
      expect(find.text('v7'), findsNothing);
      expect(find.text('3 / 4'), findsOneWidget);
      expect(find.text('Center-managed signing'), findsOneWidget);
      expect(tester.takeException(), isNull);

      await tester.binding.setSurfaceSize(const Size(1440, 900));
      await tester.pumpAndSettle();
      expect(find.text('Signed'), findsOneWidget);
      expect(find.text('v7'), findsNothing);
      expect(find.text('Active signed policy'), findsOneWidget);
      expect(tester.takeException(), isNull);
    },
  );

  testWidgets(
    'PolicyDraftStudio supports quick rule wizard, reorder lock, and access preview',
    (tester) async {
      final client = _StudioFakeClient();
      addTearDown(client.close);
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.binding.setSurfaceSize(const Size(1280, 860));

      final draft = PolicyDraft({
        'draft': {
          'id': 'd1',
          'name': 'cockpit-acl-test',
          'updatedAt': '2026-12-01T12:00:00Z',
          'policy': {
            'members': [
              {
                'nodeKey': 'nk-1',
                'name': 'edge-hk',
                'ipv4': '10.77.0.2',
                'tags': ['tag:gateway'],
                'routes': ['192.168.1.0/24'],
              },
              {
                'nodeKey': 'nk-2',
                'name': 'exit-jp',
                'ipv4': '10.77.0.5',
                'tags': ['tag:exit'],
                'routes': ['0.0.0.0/0'],
              },
            ],
            'acl': {
              'groups': {
                'group:ops': ['edge-hk'],
              },
              'hosts': {'home-lan': '192.168.1.0/24'},
              'acls': [
                {
                  'action': 'accept',
                  'proto': 'tcp',
                  'src': ['group:ops'],
                  'dst': ['tag:gateway:22,443'],
                },
              ],
            },
            'dns': {
              'magicDNS': true,
              'baseDomain': 'acktier.internal',
              'nameservers': ['1.1.1.1'],
            },
          },
        },
        'analysis': {'valid': true, 'baseStale': false, 'errors': <String>[]},
      });

      await tester.pumpWidget(
        _Harness(
          child: PolicyDraftStudio(api: ManagedNetwork(client), draft: draft),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('ACL rules (1)'), findsOneWidget);
      expect(find.text('tag:gateway:22,443'), findsOneWidget);
      expect(find.text('Policy and ACL'), findsNothing);
      expect(find.text('Quick actions'), findsNothing);

      // Run Quick rule wizard -> Allow internet via exit
      await tester.tap(find.text('Quick rule wizard'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Allow internet via exit'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Add rules'));
      await tester.pumpAndSettle();

      expect(find.text('ACL rules (2)'), findsOneWidget);
      expect(find.text('Internet:*'), findsOneWidget);
      expect(find.text('Unsaved changes'), findsOneWidget);

      // Switch to Access preview via the tab and invoke the mocked server.
      await tester.tap(find.widgetWithText(Tab, 'Access preview'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Test connectivity'));
      await tester.pumpAndSettle();
      expect(client.previewCalls, 1);
      expect(find.text('Draft: Allow'), findsOneWidget);
      expect(find.text('Published: Deny'), findsOneWidget);
      expect(tester.takeException(), isNull);
    },
  );

  testWidgets(
    'desktop LocalNodeConsole opens passwordlessly with exit node, peers ping, and netcheck',
    (tester) async {
      final local = _FakeLocalNodeClient();
      addTearDown(local.close);
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.binding.setSurfaceSize(const Size(1024, 820));

      await tester.pumpWidget(
        AckTierApp(
          home: StandaloneLocalNodeConsole(
            client: local,
            autoPoll: false,
            detectTrustedOnDisk: false,
          ),
        ),
      );
      await tester.pumpAndSettle();

      // No administrator password prompt on desktop node startup
      expect(find.text('Administrator password'), findsNothing);
      expect(find.text('Policy and ACL'), findsNothing);
      expect(find.text('10.77.0.10'), findsOneWidget);
      expect(find.text('Global exit node'), findsWidgets);
      expect(find.text('Center relay RTT'), findsOneWidget);
      expect(find.text('24.5 ms'), findsWidgets);
      expect(
        find.text('Local IPv4 NAT: Inbound port-restricted'),
        findsOneWidget,
      );

      await tester.tap(find.text('Apply'));
      await tester.pumpAndSettle();
      expect(local.exitCalls, 1);

      await tester.tap(find.text('Nodes'));
      await tester.pumpAndSettle();
      expect(find.text('tokyo-exit'), findsOneWidget);
      await tester.tap(find.text('Ping').first);
      await tester.pumpAndSettle();
      expect(local.pingCalls, 1);
      expect(find.textContaining('28.4 ms /'), findsOneWidget);
      expect(find.text('Last Ping: relay · 146.8 ms'), findsOneWidget);

      // Navigate to Diagnostics tab and run NetCheck
      await tester.tap(find.text('Diagnostics'));
      await tester.pumpAndSettle();
      expect(find.text('2 / 4'), findsOneWidget);
      expect(find.text('4 / 4'), findsNothing);
      await tester.tap(find.text('Run NetCheck'));
      await tester.pumpAndSettle();
      expect(local.netcheckCalls, 1);
      expect(find.text('Source port restricted'), findsOneWidget);

      await tester.tap(find.text('Config'));
      await tester.pumpAndSettle();
      expect(
        tester.widget<OutlinedButton>(_restartButton()).onPressed,
        isNotNull,
      );

      // Navigate to Logs tab
      await tester.tap(find.text('Logs'));
      await tester.pumpAndSettle();
      expect(find.text('INFO / MESH'), findsOneWidget);
      expect(tester.takeException(), isNull);
    },
  );

  testWidgets(
    'desktop topology shows the center separately even with no peers',
    (tester) async {
      final local = _FakeLocalNodeClient()..includePeer = false;
      addTearDown(local.close);
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.binding.setSurfaceSize(const Size(1280, 860));
      await tester.pumpWidget(
        _Harness(
          child: StandaloneLocalNodeConsole(
            client: local,
            autoPoll: false,
            detectTrustedOnDisk: false,
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('Center'), findsOneWidget);
      expect(find.text('mesh.example.com:8443'), findsOneWidget);
      expect(find.text('Center connection'), findsOneWidget);
      expect(find.text('Relay connected · 24.5 ms'), findsOneWidget);
      expect(find.text('All nodes (0)'), findsOneWidget);
      expect(find.text('Links: 0'), findsOneWidget);

      local.signalingOnly = true;
      await tester.tap(find.byTooltip('Refresh'));
      await tester.pumpAndSettle();
      expect(find.text('Signaling only · 24.5 ms'), findsOneWidget);

      local.relayConnected = false;
      local.signalingOnly = false;
      await tester.tap(find.byTooltip('Refresh'));
      await tester.pumpAndSettle();
      expect(find.text('Relay disconnected'), findsOneWidget);
      expect(find.text('Center connection'), findsNothing);
      expect(find.text('mesh.example.com:8443'), findsOneWidget);

      local.includePeer = true;
      local.relayConnected = true;
      local.signalingOnly = true;
      await tester.tap(find.byTooltip('Refresh'));
      await tester.pumpAndSettle();
      final canvas = find.byKey(const ValueKey('mesh-topology-canvas'));
      final centerTile = find.descendant(
        of: canvas,
        matching: find.byTooltip('https://mesh.example.com:8443'),
      );
      Rect nodeRect(String name) => tester.getRect(
        find
            .descendant(
              of: canvas,
              matching: find.ancestor(
                of: find.text(name),
                matching: find.byType(Material),
              ),
            )
            .first,
      );
      expect(
        tester.getCenter(centerTile).dx,
        closeTo(tester.getCenter(canvas).dx, 1),
      );
      expect(
        tester.getRect(centerTile).bottom,
        lessThan(nodeRect('desktop-node').top),
      );
      expect(
        tester.getRect(centerTile).bottom,
        lessThan(nodeRect('tokyo-exit').top),
      );
      expect(
        nodeRect('desktop-node').right,
        lessThan(nodeRect('tokyo-exit').left - 100),
      );
      expect(tester.getSize(canvas).height, lessThanOrEqualTo(240));
      expect(find.text('Reference node'), findsNothing);
      expect(tester.takeException(), isNull);
    },
  );

  testWidgets('desktop IP changes leave the controls to its right in place', (
    tester,
  ) async {
    final local = _FakeLocalNodeClient()..ipv4 = '10.0.0.1';
    addTearDown(local.close);
    addTearDown(() => tester.binding.setSurfaceSize(null));
    await tester.binding.setSurfaceSize(const Size(1440, 900));
    await tester.pumpWidget(
      _Harness(
        child: StandaloneLocalNodeConsole(
          client: local,
          autoPoll: false,
          detectTrustedOnDisk: false,
        ),
      ),
    );
    await tester.pumpAndSettle();

    final controls = [
      find.text('Global exit node'),
      find.text('Apply'),
      find.text('UDP :41641'),
    ];
    final initialPositions = controls.map(tester.getRect).toList();

    local.ipv4 = '100.127.255.254';
    await tester.tap(find.byTooltip('Refresh'));
    await tester.pumpAndSettle();

    expect(controls.map(tester.getRect), initialPositions);
    expect(tester.takeException(), isNull);
  });

  testWidgets(
    'desktop updates the peer-only count from the live status stream',
    (tester) async {
      final stream = StreamController<Json>();
      final local = _FakeLocalNodeClient(baseUrl: 'http://192.0.2.1:41920')
        ..includePeer = false
        ..watchEvents = stream.stream;
      addTearDown(local.close);
      addTearDown(stream.close);
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.binding.setSurfaceSize(const Size(1280, 860));
      await tester.pumpWidget(
        _Harness(
          child: StandaloneLocalNodeConsole(
            client: local,
            detectTrustedOnDisk: false,
            initialTrustedNode: const TrustedNodeIdentity(
              directory: 'trusted-node',
              version: 3,
              centerUrl: 'https://mesh.example.com:8443',
            ),
          ),
        ),
      );

      Future<void> pushSnapshot() async {
        stream.add({
          'type': 'snapshot',
          'status': await local.status(),
          'mesh': await local.mesh(),
        });
        await tester.pumpAndSettle();
      }

      await pushSnapshot();
      expect(find.text('Online mesh nodes'), findsOneWidget);
      expect(find.text('0 / 0'), findsOneWidget);
      await tester.tap(find.text('Nodes'));
      await tester.pumpAndSettle();
      expect(find.text('0 / 0'), findsOneWidget);
      expect(find.text('Local network owner'), findsOneWidget);
      expect(find.text('desktop-node · 10.77.0.10'), findsOneWidget);
      expect(
        find.text('mesh.example.com:8443 · Relay connected'),
        findsOneWidget,
      );
      expect(find.text('Manage network'), findsOneWidget);
      expect(find.text('No other devices in this network'), findsOneWidget);

      local.includePeer = true;
      await pushSnapshot();
      expect(find.text('1 / 1'), findsOneWidget);
      expect(find.text('tokyo-exit'), findsOneWidget);

      local.peerOnline = false;
      await pushSnapshot();
      expect(find.text('0 / 1'), findsOneWidget);

      local.includePeer = false;
      await pushSnapshot();
      expect(find.text('0 / 0'), findsOneWidget);
      expect(find.text('tokyo-exit'), findsNothing);
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox.shrink());
      await tester.pump(const Duration(seconds: 5));
    },
  );

  testWidgets(
    'paired trusted desktop node unlocks Policy and ACL visual studio tab',
    (tester) async {
      final local = _FakeLocalNodeClient();
      addTearDown(local.close);
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.binding.setSurfaceSize(const Size(1280, 860));

      await tester.pumpWidget(
        _Harness(
          child: StandaloneLocalNodeConsole(
            client: local,
            autoPoll: false,
            detectTrustedOnDisk: false,
            initialTrustedNode: const TrustedNodeIdentity(
              directory: r'C:\acktier\trusted-node',
              version: 5,
              networkId: 'net-1',
            ),
            initialTrustedPolicy: {
              'members': [
                {
                  'nodeKey': 'nk-exit',
                  'name': 'tokyo-exit',
                  'ipv4': '10.77.0.5',
                  'tags': ['tag:exit'],
                  'routes': ['0.0.0.0/0'],
                },
              ],
              'acl': {
                'groups': {
                  'group:ops': ['desktop-node'],
                },
                'hosts': {'home-lan': '192.168.1.0/24'},
                'acls': [
                  {
                    'action': 'accept',
                    'proto': 'tcp',
                    'src': ['group:ops'],
                    'dst': ['tag:exit:443'],
                  },
                ],
              },
              'dns': {
                'enableMagicDNS': true,
                'magicDNSSuffix': 'acktier.internal',
              },
              'stunAddr': '203.0.113.10:3478',
            },
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Paired trusted node unlocks Policy and ACL tab in topbar
      expect(find.text('Policy and ACL'), findsOneWidget);
      await tester.tap(find.text('Policy and ACL'));
      await tester.pumpAndSettle();

      expect(find.text('Signed'), findsOneWidget);
      expect(find.text('v5'), findsNothing);
      expect(find.text('ACL rules (1)'), findsOneWidget);
      expect(find.text('tag:exit:443'), findsOneWidget);
      expect(find.byTooltip('Duplicate rule'), findsOneWidget);
      expect(find.text('Rule protocol breakdown'), findsNothing);
      expect(find.text('Publish network policy'), findsWidgets);
      await tester.tap(find.widgetWithText(Tab, 'DNS & STUN'));
      await tester.pumpAndSettle();
      final dns = find.descendant(
        of: find.widgetWithText(CockpitField, 'Base domain suffix'),
        matching: find.byType(TextField),
      );
      final stun = find.descendant(
        of: find.widgetWithText(CockpitField, 'Primary STUN'),
        matching: find.byType(TextField),
      );
      expect(
        tester.widget<TextField>(dns).controller?.text,
        'acktier.internal',
      );
      expect(
        tester.widget<TextField>(stun).controller?.text,
        '203.0.113.10:3478',
      );
      expect(tester.takeException(), isNull);
    },
  );

  testWidgets(
    'offline desktop offers enrollment before enabling daemon startup',
    (tester) async {
      final offline = _OfflineLocalNodeClient();
      addTearDown(offline.close);
      final directory = Directory.systemTemp.createTempSync('acktier-pairing-');
      addTearDown(() => directory.deleteSync(recursive: true));
      final settingsFile = File.fromUri(
        directory.uri.resolve('desktop-settings.json'),
      );
      final settings = DesktopSettings(file: settingsFile);
      final completed = <TrustedNodeIdentity>[];
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.binding.setSurfaceSize(const Size(1280, 860));

      await tester.pumpWidget(
        _Harness(
          child: StandaloneLocalNodeConsole(
            client: offline,
            autoPoll: false,
            detectTrustedOnDisk: false,
            settings: settings,
            completeTrustedSetup: (_, _, identity) async {
              completed.add(identity);
            },
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('0 B'), findsNothing);
      expect(find.text('0 / 0'), findsNothing);
      expect(find.text('Not joined to a center'), findsOneWidget);
      expect(find.text('Join network'), findsOneWidget);
      expect(find.text('Start local daemon'), findsNothing);
      expect(find.text('Mesh live traffic'), findsNothing);
      expect(find.textContaining('demo'), findsNothing);
      expect(find.textContaining('Preview'), findsNothing);
      expect(
        find.text(
          'Connection or operation failed. Check the address and service.',
        ),
        findsNothing,
      );
      await tester.tap(find.text('Join network'));
      await tester.pumpAndSettle();
      expect(find.text('Enrollment code (optional)'), findsOneWidget);
      expect(find.text('Submit join request'), findsOneWidget);
      expect(find.text('Owner trust document (trust.json)'), findsNothing);
      expect(
        find.text('Trust file for requests without bundled trust'),
        findsOneWidget,
      );
      expect(find.text('Choose trust.json'), findsOneWidget);
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();

      await tester.tap(find.text('Diagnostics'));
      await tester.pumpAndSettle();
      expect(find.text('Unknown'), findsWidgets);
      expect(find.text('4 / 4'), findsNothing);
      _expectAlignedButtons(tester, 'Roam refresh', 'Run NetCheck');

      await tester.tap(find.text('Config'));
      await tester.pumpAndSettle();
      expect(find.text('Choose trust.json'), findsOneWidget);
      expect(tester.widget<OutlinedButton>(_restartButton()).onPressed, isNull);
      _expectAlignedButtons(tester, 'Submit join request', 'Disconnect');

      const nodeUrl = 'https://mesh.example.com:15662';
      Finder fieldByLabel(String label) => find.descendant(
        of: find.widgetWithText(CockpitField, label),
        matching: find.byType(TextField),
      );
      await tester.enterText(
        fieldByLabel('Node control URL'),
        nodeUrl,
      );
      await tester.pumpAndSettle();
      final centerAdmin = find.text('Center administration');
      await tester.ensureVisible(centerAdmin);
      await tester.pumpAndSettle();
      await tester.tap(centerAdmin.hitTestable());
      await tester.pumpAndSettle();
      expect(find.text('Connect to center'), findsOneWidget);
      final back = find.widgetWithText(OutlinedButton, 'Back');
      expect(back, findsOneWidget);
      expect(
        tester.getBottomLeft(back).dy,
        lessThan(tester.getTopLeft(find.text('Connect to center')).dy),
      );
      await tester.tap(back);
      await tester.pumpAndSettle();
      expect(find.text('Connect to center'), findsNothing);
      expect(
        tester
            .widget<TextField>(fieldByLabel('Node control URL'))
            .controller
            ?.text,
        nodeUrl,
      );

      final pairButton = find.widgetWithText(OutlinedButton, 'Pair this node');
      await tester.ensureVisible(pairButton);
      await tester.pumpAndSettle();
      await tester.tap(pairButton.hitTestable());
      await tester.pumpAndSettle();
      expect(find.text('Pairing code'), findsOneWidget);
      expect(
        tester
            .widget<TextField>(fieldByLabel('Node control URL'))
            .controller
            ?.text,
        nodeUrl,
      );
      expect(
        find.text('Trusted signing directory (absolute path)'),
        findsNothing,
      );
      await tester.tap(find.text('Advanced options'));
      await tester.pumpAndSettle();
      expect(
        tester
            .widget<TextField>(
              fieldByLabel('Trusted signing directory (absolute path)'),
            )
            .controller
            ?.text,
        desktopTrustedSigningDirectory(),
      );
      expect(
        tester
            .widget<TextField>(fieldByLabel('acktierd executable'))
            .controller
            ?.text,
        defaultDaemonExecutable(),
      );

      final signer = Directory.fromUri(directory.uri.resolve('custom-signing/'))
        ..createSync();
      final publicKey = 'b' * 64;
      File.fromUri(signer.uri.resolve('signer.json'))
          .writeAsStringSync('{"lastVersion":1}');
      File.fromUri(signer.uri.resolve('trust.json'))
          .writeAsStringSync('{"publicKey":"$publicKey","minimumVersion":1}');
      File.fromUri(signer.uri.resolve('policy.json')).writeAsStringSync('{}');
      final resolved = inspectTrustedNodeDir(signer.path)!;
      final result = resolved.withConnection(
        centerOrigin(nodeUrl),
        executable: 'custom-acktierd',
      );
      Navigator.of(tester.element(find.text('Pairing code'))).pop(result);
      await tester.pumpAndSettle();
      for (final tab in [
        'Overview',
        'Nodes',
        'Policy and ACL',
        'Diagnostics',
        'Config',
        'Logs',
      ]) {
        expect(find.text(tab), findsOneWidget);
      }
      expect(find.text('Network owner paired'), findsOneWidget);
      expect(find.text('Signing center'), findsOneWidget);
      expect(find.text(nodeUrl), findsOneWidget);
      expect(completed.single.centerUrl, nodeUrl);
      expect(find.text('Start local daemon'), findsNothing);
      expect(find.text('Mesh live traffic'), findsNothing);

      final reopened = DesktopSettings(file: settingsFile).detectTrustedNode();
      expect(reopened?.directory, signer.path);
      expect(reopened?.centerUrl, nodeUrl);
      expect(reopened?.daemonExecutable, 'custom-acktierd');

      await tester.tap(find.text('Finish local setup'));
      await tester.pumpAndSettle();
      expect(completed.length, 2);
      expect(find.text('Node control URL'), findsNothing);
      expect(find.text('Choose trust.json'), findsNothing);
      expect(find.text('Enrollment code (optional)'), findsNothing);

      settings.saveLanguage('zh');
      expect(settings.detectTrustedNode()?.centerUrl, nodeUrl);
      expect(tester.takeException(), isNull);
    },
  );

  testWidgets(
    'desktop hides network data without confirmed center authorization',
    (tester) async {
      final local = _FakeLocalNodeClient()..authorized = false;
      addTearDown(local.close);
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.binding.setSurfaceSize(const Size(1280, 860));
      await tester.pumpWidget(
        _Harness(
          child: StandaloneLocalNodeConsole(
            client: local,
            autoPoll: false,
            detectTrustedOnDisk: false,
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('Not joined to a center'), findsOneWidget);
      expect(find.textContaining('10.77.0.10'), findsNothing);
      expect(find.text('Network topology'), findsNothing);
      expect(find.text('mesh.example.com:8443'), findsNothing);
      await tester.tap(find.text('Nodes'));
      await tester.pumpAndSettle();
      expect(find.text('tokyo-exit'), findsNothing);
      expect(find.text('Not joined to a center'), findsOneWidget);

      local.authorized = true;
      await tester.tap(find.byTooltip('Refresh'));
      await tester.pumpAndSettle();
      expect(find.text('tokyo-exit'), findsOneWidget);
      expect(find.text('Connected · 10.77.0.10'), findsOneWidget);
    },
  );

  test(
    'inspectTrustedNodeDir requires paired authorization or version > 0',
    () {
      final tmp = Directory.systemTemp.createTempSync(
        'acktier-trusted-detect-',
      );
      addTearDown(() => tmp.deleteSync(recursive: true));
      final sep = Platform.pathSeparator;
      File('${tmp.path}${sep}signer.json')
          .writeAsStringSync('{"lastVersion":0}');
      File('${tmp.path}${sep}trust.json')
          .writeAsStringSync('{"networkId":"n1"}');
      File('${tmp.path}${sep}policy.json')
          .writeAsStringSync('{"members":[],"acl":{},"dns":{}}');

      // Unpaired directory (version 0, no authorization.json) is ignored
      expect(inspectTrustedNodeDir(tmp.path), isNull);

      // Paired directory (lastVersion > 0) is detected
      File('${tmp.path}${sep}signer.json')
          .writeAsStringSync('{"lastVersion":3}');
      final detected = inspectTrustedNodeDir(tmp.path);
      expect(detected, isNotNull);
      expect(detected!.version, 3);
      expect(detected.networkId, 'n1');
    },
  );
}

void _expectAlignedButtons(WidgetTester tester, String left, String right) {
  final first = find.text(left);
  final second = find.text(right);
  final buttons = find.byWidgetPredicate(
    (widget) => widget is ButtonStyleButton,
  );
  final firstRect = tester.getRect(find.ancestor(of: first, matching: buttons));
  final secondRect = tester.getRect(
    find.ancestor(of: second, matching: buttons),
  );
  expect(secondRect.top, closeTo(firstRect.top, .1));
  expect(secondRect.bottom, closeTo(firstRect.bottom, .1));
  expect(tester.getCenter(second).dy, closeTo(tester.getCenter(first).dy, .1));
}

Finder _restartButton() => find.ancestor(
  of: find.text('Restart acktierd'),
  matching: find.byWidgetPredicate((widget) => widget is OutlinedButton),
);

class _FakeLocalNodeClient extends LocalNodeClient {
  _FakeLocalNodeClient({super.baseUrl = 'http://127.0.0.1:41920'});

  int exitCalls = 0;
  int pingCalls = 0;
  int netcheckCalls = 0;
  bool authorized = true;
  bool includePeer = true;
  bool peerOnline = true;
  bool relayConnected = true;
  bool signalingOnly = false;
  String ipv4 = '10.77.0.10';
  Stream<Json>? watchEvents;

  @override
  Stream<Json> watch() => watchEvents ?? super.watch();

  @override
  Future<Json> status() async => {
    'state': 'Running',
    'networkAuthorized': authorized,
    'tunName': 'acktier0',
    'selfName': 'desktop-node',
    'selfNodeKey': 'nk-self',
    'ipv4': ipv4,
    'serverUrl': 'https://mesh.example.com:8443',
    'exitNode': 'tokyo-exit',
    'allowLanAccess': true,
    'relayConnected': relayConnected,
    if (signalingOnly) 'centerRelaySignalingOnly': true,
    'centerRelayRttMs': 24.5,
    'nat': {
      'type': 'port-restricted',
      'mapping': 'unchanged-same-address',
      'filtering': 'port-restricted',
      'publicUdpAddr': '198.51.100.4:41641',
    },
    'gatewayProxiedPkts': 1240,
    'aclActiveRules': 6,
    'aclDroppedIn': 2,
    'aclDroppedOut': 0,
    'activeProtocols': {'udp': ':41641', 'hy2': ':41643'},
    'magicDNSSuffix': 'acktier.internal',
    'revision': 12,
    'peers': [
      if (includePeer)
        {
          'nodeKey': 'nk-exit',
          'name': 'tokyo-exit',
          'ipv4': '10.77.0.5',
          'os': 'linux',
          'online': peerOnline,
          'activePath': 'direct-hy2',
          'rttMillis': 28.4,
          'rxBytes': 1048576,
          'txBytes': 524288,
          'approvedRoutes': ['0.0.0.0/0'],
        },
    ],
  };

  @override
  Future<Json> mesh() async => {'canRelay': false, 'routes': <Json>[]};

  @override
  Future<void> setExitNode(
    String exitNode, {
    bool? allowLanAccess,
    List<String>? exitBypass,
  }) async {
    exitCalls++;
  }

  @override
  Future<Json> ping(String target, {int timeoutMs = 3000}) async {
    pingCalls++;
    return {
      'targetName': 'tokyo-exit',
      'targetIP': '10.77.0.5',
      'rttMillis': 146.8,
      'via': 'relay',
    };
  }

  @override
  Future<Json> netCheck() async {
    netcheckCalls++;
    return {
      'relayConnected': true,
      'centerRelayRttMs': 24.5,
      'nat': (await status())['nat'],
      'localTransports': {'udp': ':41641', 'hy2': ':41643'},
      'candidateCount': 1,
      'candidates': [
        {'addr': '198.51.100.4:41641', 'proto': 'udp'},
      ],
    };
  }
}

class _OfflineLocalNodeClient extends LocalNodeClient {
  _OfflineLocalNodeClient() : super(baseUrl: 'http://127.0.0.1:41920');

  @override
  Future<Json> status() async =>
      throw const AppFailure('daemon_unreachable', 'offline');
}
