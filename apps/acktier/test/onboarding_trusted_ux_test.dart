import 'dart:io';

import 'package:acktier_app/acktier.dart';
import 'package:acktier_app/main.dart';
import 'package:acktier_app/src/services/desktop_settings.dart';
import 'package:acktier_app/src/services/invite_bundle.dart';
import 'package:acktier_app/src/ui/standalone_local_node_console.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

class _FakeTrustedDriver implements TrustedNodeDriver {
  _FakeTrustedDriver({required this.expiresAt, this.baseVersion = 2});

  @override
  final Uri center = Uri.parse('https://mesh.example.com:8443');

  @override
  final String directory = '/fake/trusted';

  final DateTime expiresAt;
  final int baseVersion;
  final List<Json> pending = [
    {'nodeKey': 'nodekey:${'d' * 64}', 'hostname': 'office-laptop'},
  ];
  final members = <Json>[];
  final devices = <Json>[];
  final List<String> published = [];
  final List<int?> submittedVersions = [];
  int externalUpdates = 0;
  int renewed = 0;

  int get activeVersion =>
      baseVersion + published.length + renewed + externalUpdates;

  @override
  Future<void> pair(String code) async {}

  @override
  Future<List<Json>> list(String name) async => switch (name) {
    'requests' => List<Json>.of(pending),
    'nodes' => List<Json>.of(devices),
    'key-list' => const [],
    _ => const [],
  };

  @override
  Future<Json> createKey(String label, int hours, bool reusable) async => {
    'key': 'ackkey-created-test',
    'row': {'id': 'k1', 'label': label, 'reusable': reusable},
  };

  @override
  Future<void> revokeKey(String id) async {}

  @override
  Future<void> rejectRequest(String nodeKey) async {
    pending.removeWhere((r) => r['nodeKey'] == nodeKey);
  }

  @override
  Future<Json> prepareMember(Json draft, String nodeKey, String name) async => {
    'id': 2,
    'nodeKey': nodeKey,
    'name': name.isEmpty ? 'office-laptop' : name,
    'ipv4': '10.77.0.2',
  };

  @override
  Future<String> apply(String source, {int? expectedVersion}) async {
    submittedVersions.add(expectedVersion);
    if (expectedVersion != activeVersion) {
      throw const AppFailure('active_policy_changed');
    }
    published.add(source);
    pending.clear();
    return 'Published signed policy v3.';
  }

  @override
  Future<String> renew() async {
    renewed++;
    return 'Published signed policy v3.';
  }

  @override
  Future<TrustedSignerSnapshot?> inspect() async => TrustedSignerSnapshot(
    version: activeVersion,
    networkId: 'net-test',
    publicKey: 'c' * 64,
    centerUrl: center.toString(),
    expiresAt: expiresAt,
    trustJson: '{"publicKey":"${'c' * 64}","minimumVersion":2}',
    policy: {
      'members': members,
      'acl': {'acls': <Json>[]},
      'dns': {'enableMagicDNS': true, 'magicDNSSuffix': 'ack.internal'},
    },
  );
}

class _OfflineClient extends LocalNodeClient {
  _OfflineClient() : super(baseUrl: 'http://127.0.0.1:1');

  @override
  Future<Json> status() async => throw const AppFailure('daemon_unreachable');
}

void main() {
  testWidgets('member workbench uses the width and stacks on narrow screens', (
    tester,
  ) async {
    final driver = _FakeTrustedDriver(
      expiresAt: DateTime.now().add(const Duration(days: 7)),
    );
    final member = <String, dynamic>{
      'nodeKey': 'nodekey:${'a' * 64}',
      'name': 'office-router',
      'ipv4': '10.77.0.2',
      'ipv6': 'fd77::2',
      'tags': ['tag:gateway'],
      'routes': ['192.168.1.0/24'],
    };
    driver.pending.clear();
    driver.members.add(member);
    driver.devices.add({...member, 'online': true});
    addTearDown(() => tester.binding.setSurfaceSize(null));
    await tester.binding.setSurfaceSize(const Size(1280, 900));
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: TrustedAclStudio(
            identity: const TrustedNodeIdentity(
              directory: '/fake/trusted',
              version: 2,
              centerUrl: 'https://mesh.example.com:8443',
            ),
            centerUrl: 'https://mesh.example.com:8443',
            driver: driver,
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    final membersTab = find.widgetWithText(Tab, 'Members & routes (1)');
    final tabBar = tester.widget<TabBar>(find.byType(TabBar));
    final selectedShape = (tabBar.indicator! as BoxDecoration).borderRadius;
    final target = tester.widget<InkWell>(
      find.ancestor(of: membersTab, matching: find.byType(InkWell)).first,
    );
    expect(target.borderRadius, selectedShape);
    final overlay = target.overlayColor!;
    expect(
      overlay.resolve({WidgetState.focused})!.a,
      greaterThan(overlay.resolve({WidgetState.hovered})!.a),
    );
    await tester.tap(membersTab);
    await tester.pumpAndSettle();

    final main = find.byKey(const ValueKey('policy-members-panel'));
    final side = find.byKey(const ValueKey('policy-devices-panel'));
    expect(tester.getTopRight(main).dx, lessThan(tester.getTopLeft(side).dx));
    expect(tester.getTopLeft(main).dy, tester.getTopLeft(side).dy);
    expect(find.text('No pending join requests'), findsOneWidget);
    expect(find.text('Overlay address'), findsOneWidget);
    expect(find.text('fd77::2'), findsOneWidget);
    expect(find.text('192.168.1.0/24'), findsOneWidget);
    expect(find.byTooltip('Edit member'), findsOneWidget);

    await tester.binding.setSurfaceSize(const Size(390, 844));
    await tester.pumpAndSettle();
    expect(tester.getBottomLeft(side).dy, lessThan(tester.getTopLeft(main).dy));
    expect(find.text('Overlay address'), findsNothing);
    expect(find.textContaining('192.168.1.0/24'), findsOneWidget);
    expect(tester.takeException(), isNull);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  for (final (locale, aclLabel, sourceLabel) in const [
    (Locale('zh'), 'ACL 访问规则 (0)', '策略源文件'),
    (Locale('en'), 'ACL rules (0)', 'Policy source'),
  ]) {
    for (final brightness in Brightness.values) {
      testWidgets('policy tabs fit ${locale.languageCode} ${brightness.name}', (
        tester,
      ) async {
        final driver = _FakeTrustedDriver(
          expiresAt: DateTime.now().add(const Duration(days: 7)),
        );
        final tabBar = find.byType(TabBar);
        final first = find.widgetWithText(Tab, aclLabel);
        final last = find.widgetWithText(Tab, sourceLabel);
        addTearDown(() => tester.binding.setSurfaceSize(null));
        await tester.binding.setSurfaceSize(const Size(1280, 800));
        await tester.pumpWidget(
          MaterialApp(
            theme: ackTierTheme(brightness),
            locale: locale,
            localizationsDelegates: GlobalMaterialLocalizations.delegates,
            supportedLocales: const [Locale('zh'), Locale('en')],
            home: Scaffold(
              body: TrustedAclStudio(
                identity: const TrustedNodeIdentity(
                  directory: '/fake/trusted',
                  version: 2,
                  centerUrl: 'https://mesh.example.com:8443',
                ),
                driver: driver,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(Theme.of(tester.element(tabBar)).brightness, brightness);
        expect(first.hitTestable(), findsOneWidget);
        expect(last.hitTestable(), findsOneWidget);

        await tester.binding.setSurfaceSize(const Size(390, 844));
        await tester.pumpAndSettle();
        await tester.ensureVisible(last);
        await tester.pumpAndSettle();
        expect(last.hitTestable(), findsOneWidget);
        await tester.tap(last);
        await tester.pumpAndSettle();
        expect(tester.widget<TabBar>(tabBar).controller!.index, 4);
        expect(tester.takeException(), isNull);
        await tester.pumpWidget(const SizedBox.shrink());
      });
    }
  }

  test(
    'parseSmartJoinInput parses invite bundle, CLI command, and .trust1.',
    () {
      final invite = formatClientInvite(
        serverUrl: 'https://mesh.example.com:8443',
        authKey: 'ackkey-secret',
        trustJson: '{"publicKey":"${'a' * 64}","minimumVersion":3}',
      );
      final parsedInvite = parseSmartJoinInput(invite);
      expect(parsedInvite.serverUrl, 'https://mesh.example.com:8443');
      expect(parsedInvite.authKey, 'ackkey-secret');
      expect(parsedInvite.trustJson, contains('"minimumVersion":3'));
      expect(parsedInvite.hasBundledTrust, isTrue);

      final parsedCli = parseSmartJoinInput(
        'acktierd up --server "https://node.example:9443" --auth-key "ackkey-cli.trust1.xyz"',
      );
      expect(parsedCli.serverUrl, 'https://node.example:9443');
      expect(parsedCli.authKey, 'ackkey-cli.trust1.xyz');
      expect(parsedCli.hasBundledTrust, isTrue);

      final parsedTrust = parseSmartJoinInput(
        '{"publicKey":"${'b' * 64}","minimumVersion":1}',
      );
      expect(parsedTrust.serverUrl, isNull);
      expect(parsedTrust.authKey, isNull);
      expect(parsedTrust.trustJson, isNotNull);
    },
  );

  test('invalid JSON invites do not supply partial enrollment fields', () {
    for (final text in [
      '{"acktierInvite":1,"serverUrl":42,"authKey":"ackkey-fixture"}',
      '{"acktierInvite":1,"serverUrl":"https://mesh.example","authKey":false}',
      '{"authKey":"ackkey-fixture","trust":{"publicKey":"x","minimumVersion":0}}',
      '{"authKey":"ackkey-fixture","trust":',
      '{"serverUrl":"invalid-center","authKey":"ackkey-fixture"}',
    ]) {
      expect(parseSmartJoinInput(text).isEmpty, isTrue, reason: text);
    }
  });

  testWidgets('desktop persists selected theme mode across restarts', (
    tester,
  ) async {
    final dir = Directory.systemTemp.createTempSync('acktier-theme-');
    addTearDown(() => dir.deleteSync(recursive: true));
    final settingsFile = File.fromUri(dir.uri.resolve('desktop-settings.json'));
    final offline = _OfflineClient();
    addTearDown(offline.close);
    addTearDown(() => tester.binding.setSurfaceSize(null));
    await tester.binding.setSurfaceSize(const Size(1280, 860));

    Future<void> pumpInstance() async {
      await tester.pumpWidget(
        AckTierApp(
          desktopSettings: DesktopSettings(file: settingsFile),
          home: StandaloneLocalNodeConsole(
            client: offline,
            autoPoll: false,
            detectTrustedOnDisk: false,
          ),
        ),
      );
      await tester.pumpAndSettle();
    }

    await pumpInstance();
    expect(find.text('Quick join'), findsOneWidget);
    expect(find.text('Dark theme'), findsOneWidget);
    await tester.tap(find.text('Dark theme'));
    await tester.pumpAndSettle();
    expect(DesktopSettings(file: settingsFile).themeMode, 'dark');

    await tester.pumpWidget(const SizedBox.shrink());
    await pumpInstance();
    expect(find.text('Light theme'), findsOneWidget);
  });

  testWidgets(
    'a dirty policy keeps its original version and a new approval stays staged',
    (tester) async {
      const baseVersion = 1000000000000000001;
      final driver = _FakeTrustedDriver(
        expiresAt: DateTime.now().add(const Duration(days: 7)),
        baseVersion: baseVersion,
      );
      await tester.binding.setSurfaceSize(const Size(1280, 900));
      addTearDown(() => tester.binding.setSurfaceSize(null));

      Future<void> setVisible(bool visible) async {
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: TrustedAclStudio(
                identity: const TrustedNodeIdentity(
                  directory: '/fake/trusted',
                  version: baseVersion,
                ),
                driver: driver,
                visible: visible,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
      }

      await setVisible(true);
      expect(find.text('Signed'), findsOneWidget);
      expect(find.textContaining('$baseVersion'), findsNothing);
      expect(find.text('Quick rule wizard'), findsOneWidget);
      final sourceTab = find.widgetWithText(Tab, 'Policy source');
      await tester.ensureVisible(sourceTab);
      await tester.tap(sourceTab);
      await tester.pumpAndSettle();
      expect(
        find.byWidgetPredicate(
          (widget) =>
              widget is SelectableText &&
              widget.data == 'Signed version: $baseVersion',
        ),
        findsOneWidget,
      );
      expect(find.text('Policy and ACL'), findsNothing);
      expect(find.text('Quick actions'), findsNothing);
      final dnsTab = find.widgetWithText(Tab, 'DNS & STUN');
      await tester.ensureVisible(dnsTab);
      await tester.tap(dnsTab);
      await tester.pumpAndSettle();
      await tester.enterText(
        find.descendant(
          of: find.widgetWithText(CockpitField, 'Base domain suffix'),
          matching: find.byType(TextField),
        ),
        'local-draft.test',
      );
      await tester.pumpAndSettle();

      await setVisible(false);
      driver.externalUpdates++;
      await setVisible(true);
      expect(find.text('local-draft.test'), findsOneWidget);
      expect(
        find.textContaining('The active policy has changed.'),
        findsOneWidget,
      );

      await tester.tap(
        find.textContaining('Pending device enrollment requests'),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.text('Approve device'));
      await tester.pumpAndSettle();
      expect(find.text('Approve & publish now'), findsNothing);
      await tester.tap(find.byType(Checkbox));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Add to policy draft'));
      await tester.pumpAndSettle();
      expect(driver.submittedVersions, isEmpty);

      await tester.tap(find.text('Publish network policy').first);
      await tester.pumpAndSettle();
      await tester.tap(find.text('Continue'));
      await tester.pumpAndSettle();
      expect(driver.submittedVersions, [baseVersion]);
      expect(driver.published, isEmpty);
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );

  testWidgets(
    'TrustedAclStudio shows expiring lease warning and supports one-step Approve & publish now',
    (tester) async {
      final driver = _FakeTrustedDriver(
        expiresAt: DateTime.now().add(const Duration(hours: 12)),
      );
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.binding.setSurfaceSize(const Size(1280, 900));

      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: TrustedAclStudio(
              identity: const TrustedNodeIdentity(
                directory: '/fake/trusted',
                version: 2,
                centerUrl: 'https://mesh.example.com:8443',
              ),
              centerUrl: 'https://mesh.example.com:8443',
              driver: driver,
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Expiring within 48h banner and pending request banner appear
      expect(find.textContaining('expires within 48 hours'), findsOneWidget);
      expect(
        find.textContaining('Pending device enrollment requests'),
        findsOneWidget,
      );

      // Tap pending banner to jump directly to Members & routes tab
      await tester.tap(
        find.textContaining('Pending device enrollment requests'),
      );
      await tester.pumpAndSettle();
      expect(find.text('office-laptop'), findsOneWidget);

      // Approve & publish now in a single step using visual verification checkbox
      await tester.tap(find.text('Approve device'));
      await tester.pumpAndSettle();
      await tester.tap(find.byType(Checkbox));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Approve & publish now'));
      await tester.pumpAndSettle();

      expect(driver.published, hasLength(1));
      expect(driver.published.single, contains('office-laptop'));
      expect(find.text('Published'), findsOneWidget);
      expect(find.textContaining('Published signed policy v'), findsNothing);
      await tester.pump(const Duration(seconds: 5));
      await tester.pumpAndSettle();
      expect(find.text('Published'), findsNothing);

      await tester.tap(find.text('Renew authorization').first);
      await tester.pumpAndSettle();
      await tester.tap(find.text('Continue'));
      await tester.pumpAndSettle();
      expect(driver.renewed, 1);
      expect(find.text('Authorization renewed'), findsOneWidget);
      await tester.pump(const Duration(seconds: 5));
      await tester.pumpAndSettle();
      expect(find.text('Authorization renewed'), findsNothing);

      await tester.pumpWidget(const SizedBox.shrink());
    },
  );

  testWidgets(
    'TrustedAclStudio publishes ACL rule changes in one step without secondary publish click',
    (tester) async {
      final driver = _FakeTrustedDriver(
        expiresAt: DateTime.now().add(const Duration(days: 7)),
      );
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.binding.setSurfaceSize(const Size(1280, 900));

      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: TrustedAclStudio(
              identity: const TrustedNodeIdentity(
                directory: '/fake/trusted',
                version: 2,
                centerUrl: 'https://mesh.example.com:8443',
              ),
              centerUrl: 'https://mesh.example.com:8443',
              driver: driver,
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Clean ACL tab does not show a redundant Publish network policy button.
      expect(find.text('Publish network policy'), findsNothing);

      // Adding an ACL rule publishes immediately in one step without secondary publish click.
      await tester.tap(find.text('Add ACL rule'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Allow full mesh'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Save'));
      await tester.pumpAndSettle();
      expect(driver.published, hasLength(1));
      expect(find.text('Published'), findsOneWidget);
      await tester.pump(const Duration(seconds: 5));
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );
}
