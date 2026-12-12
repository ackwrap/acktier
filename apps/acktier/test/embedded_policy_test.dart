import 'dart:convert';

import 'package:acktier_app/acktier.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

const _members = <Json>[
  {'id': 1, 'name': 'laptop', 'nodeKey': 'one', 'ipv4': '10.77.0.1'},
  {
    'id': 2,
    'name': 'office-router',
    'nodeKey': 'two',
    'ipv4': '10.77.0.2',
    'routes': ['0.0.0.0/0', '192.168.7.0/24', '::/0'],
  },
];
const _rules = <Json>[
  {
    'action': 'accept',
    'proto': '*',
    'src': ['node:2'],
    'dst': ['autogroup:internet:*'],
  },
  {
    'action': 'accept',
    'proto': 'tcp',
    'src': ['node:1'],
    'dst': ['autogroup:internet:443', 'office:443', '[::/0]:443'],
  },
];
const _hosts = {'office': '192.168.7.0/24', 'wan': '0.0.0.0/0'};
const _groups = {
  'group:ops': ['node:1'],
};
const _policy = <String, dynamic>{
  'members': _members,
  'acl': {'groups': _groups, 'hosts': _hosts, 'acls': _rules},
  'dns': {'enableMagicDNS': true, 'magicDNSSuffix': 'example.test'},
};
const _trust = '{"publicKey":"demo-public","minimumVersion":2}';
const _pane = ValueKey('policy-host');

class _Signer implements TrustedNodeValidityDriver {
  _Signer({this.trust = _trust});

  final String? trust;
  final published = <Json>[];

  @override
  final center = Uri.parse('https://mesh.example.test');
  @override
  String get directory => 'host';

  @override
  Future<TrustedSignerSnapshot> inspect() async => TrustedSignerSnapshot(
    version: 2 + published.length,
    trustJson: trust,
    policy: published.lastOrNull ?? _policy,
  );

  @override
  Future<List<Json>> list(String name) async => name == 'nodes'
      ? [
          {
            ..._members.last,
            'exitNode': 'edge',
            'exitNodeWarning': 'test warning',
          },
        ]
      : [];

  @override
  Future<Json> createKey(String label, int hours, bool reusable) async => {
    'key': 'ackkey-demo',
  };

  @override
  Future<String> apply(
    String source, {
    int? expectedVersion,
    int? validForHours,
  }) async {
    expect(expectedVersion, 2 + published.length);
    expect(validForHours, 168);
    published.add(jsonDecode(source) as Json);
    return 'ok';
  }

  @override
  dynamic noSuchMethod(Invocation invocation) =>
      fail('Unexpected driver call: $invocation');
}

Widget _studio(_Signer driver, {bool showExitInfo = false}) => TrustedAclStudio(
  identity: const TrustedNodeIdentity(directory: 'host', version: 2),
  driver: driver,
  showExitInfo: showExitInfo,
);

Future<void> _mount(
  WidgetTester tester,
  Widget child, {
  double width = 1280,
  double? windowWidth,
  String locale = 'en',
  EdgeInsets padding = EdgeInsets.zero,
  double maxWidth = double.infinity,
}) async {
  tester.view.devicePixelRatio = 1;
  tester.view.physicalSize = Size(windowWidth ?? width, 1000);
  addTearDown(tester.view.resetDevicePixelRatio);
  addTearDown(tester.view.resetPhysicalSize);
  await tester.pumpWidget(
    MaterialApp(
      theme: ackTierTheme(Brightness.light, platform: TargetPlatform.windows),
      locale: Locale(locale),
      supportedLocales: AckTierLocaleScope.supportedLocales,
      localizationsDelegates: AckTierLocaleScope.delegates,
      home: Scaffold(
        body: Center(
          child: SizedBox(
            key: _pane,
            width: width,
            height: 900,
            child: AckTierWorkbenchLayout(
              maxWidth: maxWidth,
              padding: padding,
              child: child,
            ),
          ),
        ),
      ),
    ),
  );
  await tester.pumpAndSettle();
}

Future<void> _tap(WidgetTester tester, Finder target) async {
  await tester.ensureVisible(target);
  await tester.pumpAndSettle();
  await tester.tap(target);
  await tester.pumpAndSettle();
}

void _noExits(WidgetTester tester) {
  final pattern = RegExp(
    r'exit|internet|出口|公网|0\.0\.0\.0/0|::/0|test warning',
    caseSensitive: false,
  );
  expect(find.textContaining(pattern), findsNothing);
  for (final field in tester.widgetList<TextField>(find.byType(TextField))) {
    expect(field.controller?.text ?? '', isNot(matches(pattern)));
    expect(field.decoration?.hintText ?? '', isNot(matches(pattern)));
  }
  for (final item in tester.widgetList<SelectableText>(
    find.byType(SelectableText),
  )) {
    expect(item.data ?? '', isNot(matches(pattern)));
  }
}

void _expectTabEdges(WidgetTester tester, double left, double right) {
  final cards = find.descendant(
    of: find.byType(TabBarView),
    matching: find.byType(Card),
  );
  final bounds = [
    for (var i = 0; i < cards.evaluate().length; i++)
      tester.getRect(cards.at(i)),
  ];
  expect(bounds.map((r) => r.left), contains(closeTo(left, .01)));
  expect(bounds.map((r) => r.right), contains(closeTo(right, .01)));
}

void main() {
  for (final locale in ['en', 'zh']) {
    final zh = locale == 'zh';
    for (final width in [1920.0, 430.0]) {
      testWidgets('studio sizes all tabs to the host ($locale, $width)', (
        tester,
      ) async {
        await _mount(
          tester,
          _studio(_Signer()),
          width: width,
          windowWidth: 2120,
          locale: locale,
        );
        final bounds = tester.getRect(find.byKey(_pane));
        final kpis = find.byType(PolicyTopKpisBar);
        if (width > 720) {
          expect(tester.widget<PolicyTopKpisBar>(kpis).ruleCount, 1);
          expect(tester.widget<PolicyTopKpisBar>(kpis).hostCount, 1);
          expect(tester.getSize(kpis).width, width);
        } else {
          expect(kpis, findsNothing);
        }
        expect(tester.getRect(find.byType(Card).first).top, bounds.top);
        expect(
          find.text(zh ? 'ACL 访问规则 (1)' : 'ACL rules (1)'),
          findsOneWidget,
        );
        for (var i = 0; i < 5; i++) {
          if (i > 0) await _tap(tester, find.byType(Tab).at(i));
          _expectTabEdges(tester, bounds.left, bounds.right);
          _noExits(tester);
          if (i == 1) {
            expect(find.textContaining('192.168.7.0/24'), findsOneWidget);
            await _tap(tester, find.byType(ExpansionTile));
            expect(find.textContaining('"office-router"'), findsOneWidget);
            _noExits(tester);
            await _tap(tester, find.byType(ExpansionTile));
          }
          if (i == 2) {
            expect(
              find.text(zh ? '复制 trust.json' : 'Copy trust.json'),
              findsNWidgets(2),
            );
          }
          if (i == 4) {
            expect(find.textContaining('office:443'), findsOneWidget);
          }
        }
        await tester.pumpWidget(const SizedBox.shrink());
      });
    }

    testWidgets('embedded rules, wizard and matrix without exits ($locale)', (
      tester,
    ) async {
      final draft = jsonDecode(jsonEncode(_policy)) as Json;
      await _mount(
        tester,
        StudioAclTab(
          rules: _rules,
          groups: _groups,
          hosts: _hosts,
          members: _members,
          policy: _policy,
          basePolicy: _policy,
          showExitInfo: false,
          query: '',
          onQueryChanged: (_) {},
          mutatePolicy: (fn) => fn(draft),
        ),
        width: 430,
        locale: locale,
      );
      _noExits(tester);
      await _tap(tester, find.text(zh ? '测试连通性' : 'Test connectivity'));
      expect(find.text('192.168.7.0/24'), findsWidgets);
      expect(find.text('10.77.0.2'), findsOneWidget);
      _noExits(tester);
      await _tap(tester, find.text(zh ? '全部成员和主机' : 'All members and hosts'));
      _noExits(tester);
      await _tap(tester, find.text('office (192.168.7.0/24)').last);
      expect(find.text('10.77.0.2'), findsNothing);
      await _tap(tester, find.text(zh ? '完成' : 'Done'));
      await _tap(tester, find.text(zh ? '新增 ACL 规则' : 'Add ACL rule'));
      _noExits(tester);
      await _tap(tester, find.text(zh ? '运维 SSH/HTTPS' : 'Ops SSH/HTTPS'));
      await _tap(tester, find.byType(FilledButton).last);
      final rules = draft['acl']['acls'] as List;
      expect(rules.last['dst'], ['*:22,443']);
      await _tap(tester, find.text(zh ? '快捷场景向导' : 'Quick rule wizard'));
      _noExits(tester);
      expect(find.text(zh ? '单向隔离节点' : 'One-way isolate node'), findsOneWidget);
      expect(find.text(zh ? '全网互联放行' : 'Allow full mesh'), findsOneWidget);
      await _tap(tester, find.text(zh ? '添加规则' : 'Add rules'));
      final updated = draft['acl']['acls'] as List;
      expect(updated.first['src'], ['node:1']);
      expect(updated.last['dst'], ['node:1:*']);
      expect(updated.sublist(1, 3), _rules);
    });
  }

  testWidgets(
    'member and mixed rule edits preserve hidden entries on publish',
    (tester) async {
      final driver = _Signer();
      await _mount(tester, _studio(driver), width: 430);
      await _tap(tester, find.byTooltip('Edit ACL rule'));
      _noExits(tester);
      await _tap(tester, find.text('Block SMB/RDP'));
      await _tap(tester, find.byType(FilledButton).last);
      final rules = driver.published.single['acl']['acls'] as List;
      expect(rules.first, _rules.first);
      expect(rules[1], {
        ..._rules.last,
        'dst': ['autogroup:internet:443', '[::/0]:443'],
      });
      expect(rules.last['action'], 'drop');
      expect(rules.last['dst'], ['*:445,3389']);
      await _tap(tester, find.byType(Tab).at(1));
      await _tap(tester, find.byTooltip('Edit member').last);
      _noExits(tester);
      final field = find
          .descendant(
            of: find.byType(AlertDialog),
            matching: find.byType(TextField),
          )
          .last;
      expect(
        tester.widget<TextField>(field).controller!.text,
        '192.168.7.0/24',
      );
      await tester.enterText(field, '::/0');
      await _tap(tester, find.text('Continue'));
      expect(driver.published, hasLength(1));
      expect(find.text('Use a member or subnet.'), findsOneWidget);
      await tester.enterText(field, '10.10.0.0/16');
      await _tap(tester, find.text('Continue'));
      final changed = driver.published.last;
      expect(changed['members'][1]['routes'], [
        '0.0.0.0/0',
        '10.10.0.0/16',
        '::/0',
      ]);
      expect(changed['acl']['acls'], rules);
      expect(_members.last['routes'], ['0.0.0.0/0', '192.168.7.0/24', '::/0']);
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );

  testWidgets(
    'move and delete affect only visible rules, preserving hidden targets',
    (tester) async {
      const lan = <String, dynamic>{
        'action': 'accept',
        'proto': 'udp',
        'src': ['*'],
        'dst': ['office:53'],
      };
      final draft = <String, dynamic>{
        'acl': <String, dynamic>{
          'acls': [lan, ..._rules],
        },
      };
      List<Json> rules() => draft['acl']['acls'] as List<Json>;
      await _mount(
        tester,
        StatefulBuilder(
          builder: (context, update) => StudioAclTab(
            rules: rules(),
            groups: _groups,
            hosts: _hosts,
            members: _members,
            compactWorkbench: true,
            showExitInfo: false,
            query: '',
            onQueryChanged: (_) {},
            mutatePolicy: (fn) => update(() => fn(draft)),
          ),
        ),
        padding: const EdgeInsets.all(20),
        maxWidth: 900,
      );
      expect(tester.getSize(find.byType(Card).first).width, 900);
      await _tap(tester, find.byTooltip('Move up').last);
      expect(rules().first['dst'], ['office:443']);
      expect(rules()[1], _rules.first);
      expect(rules()[2]['dst'], ['autogroup:internet:443', '[::/0]:443']);
      expect(rules().last, lan);
      await _tap(tester, find.byTooltip('Delete').first);
      expect(rules(), [
        _rules.first,
        {
          ..._rules.last,
          'dst': ['autogroup:internet:443', '[::/0]:443'],
        },
        lan,
      ]);
      _noExits(tester);
    },
  );

  testWidgets(
    'injected signer supplies public trust for both copy actions and invites',
    (tester) async {
      final messenger = tester.binding.defaultBinaryMessenger;
      String? copied;
      messenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
        if (call.method == 'Clipboard.setData') {
          copied = call.arguments['text'] as String;
        }
        return null;
      });
      addTearDown(
        () => messenger.setMockMethodCallHandler(SystemChannels.platform, null),
      );
      final driver = _Signer();
      await _mount(
        tester,
        _studio(driver),
        padding: const EdgeInsets.all(30),
        maxWidth: 900,
      );
      _expectTabEdges(tester, 190, 1090);
      final copy = find.text('Copy trust.json');
      await _tap(tester, copy);
      expect(copied, _trust);
      copied = null;
      await _tap(tester, find.byType(Tab).at(2));
      _expectTabEdges(tester, 190, 1090);
      await _tap(tester, copy.last);
      expect(copied, _trust);
      await tester.tap(find.text('Create enrollment code'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));
      await tester.enterText(
        find
            .descendant(
              of: find.byType(AlertDialog),
              matching: find.byType(TextFormField),
            )
            .first,
        'test',
      );
      await tester.tap(find.text('Continue'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));
      await tester.tap(find.text('Copy client invite'));
      await tester.pump();
      final invite = jsonDecode(copied!) as Json;
      expect(invite['trust'], jsonDecode(_trust));
      expect(invite['serverUrl'], driver.center.toString());
      expect(invite['authKey'], 'ackkey-demo');
      await tester.tap(find.text('Close'));
      await tester.pumpAndSettle();
      await _mount(tester, _studio(_Signer(trust: '  ')));
      expect(copy, findsNothing);
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );

  testWidgets(
    'standalone policy defaults still show the preset, wizard and routes',
    (tester) async {
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = const Size(1920, 900);
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPhysicalSize);
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: TrustedAclStudio(
              driver: _Signer(),
              identity: const TrustedNodeIdentity(
                directory: 'host',
                version: 2,
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(tester.getSize(find.byType(PolicyTopKpisBar)).width, 1312);
      await _tap(tester, find.text('Add ACL rule'));
      expect(find.text('Allow exit internet'), findsOneWidget);
      await _tap(tester, find.text('Cancel'));
      await _tap(tester, find.text('Quick rule wizard'));
      expect(find.text('Allow internet via exit'), findsOneWidget);
      await _tap(tester, find.text('Cancel'));
      await _tap(tester, find.byType(Tab).at(1));
      expect(find.text('Set up IPv4 exit'), findsNWidgets(2));
      await _tap(tester, find.byTooltip('Edit member').last);
      expect(find.text('+ 0.0.0.0/0'), findsOneWidget);
      expect(find.text('+ ::/0'), findsOneWidget);
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );
}
