import 'package:acktier_app/src/services/center.dart';
import 'package:acktier_app/src/ui/policy_acl_helpers.dart';
import 'package:acktier_app/src/ui/policy_acl_modals.dart';
import 'package:acktier_app/src/ui/policy_studio_acl.dart';
import 'package:acktier_app/src/ui/theme.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

Widget _wrap(Widget child) => MaterialApp(
  theme: ackTierTheme(Brightness.light, platform: TargetPlatform.windows),
  locale: const Locale('en'),
  localizationsDelegates: GlobalMaterialLocalizations.delegates,
  supportedLocales: const [Locale('en'), Locale('zh')],
  home: Scaffold(body: child),
);

void main() {
  final nkA = 'a' * 64;
  final nkB = 'b' * 64;
  final unknownNk = 'c' * 64;
  final members = <Json>[
    {
      'id': 1,
      'name': 'yecao-hk',
      'ipv4': '10.77.77.2',
      'nodeKey': 'nodekey:$nkA',
      'tags': ['tag:exit'],
      'routes': ['0.0.0.0/0'],
    },
    {
      'name': 'trusted-node',
      'ipv4': '10.77.77.3',
      'nodeKey': 'nodekey:$nkB',
      'tags': ['tag:ops'],
    },
  ];
  final groups = <String, List<String>>{
    'group:ops': ['nodekey:$nkB'],
  };
  final hosts = <String, String>{'home-lan': '192.168.1.0/24'};

  test('formatAclToken and validateAclRule match backend compiler rules', () {
    expect(
      formatAclToken('nodekey:$nkA:53', members: members, groups: groups),
      'yecao-hk (node:1):53',
    );
    expect(
      formatAclToken('nodekey:$nkB', members: members, groups: groups),
      'trusted-node',
    );
    expect(
      formatAclToken('nodekey:$unknownNk', members: members, groups: groups),
      'nodekey:cccccc…cccc',
    );
    expect(
      formatAclToken('autogroup:internet:*', members: members, groups: groups),
      'Internet:*',
    );

    expect(
      validateAclRule(
        {
          'action': 'drop',
          'proto': 'tcp',
          'src': ['group:ops'],
          'dst': ['home-lan:443'],
        },
        hosts: hosts,
        groups: groups,
      ),
      isEmpty,
    );
    expect(
      validateAclRule(
        {
          'action': 'deny',
          'proto': 'tcp',
          'src': ['*'],
          'dst': ['*:*'],
        },
        hosts: hosts,
        groups: groups,
      ),
      isNotEmpty,
    );
    expect(
      validateAclRule(
        {
          'action': 'accept',
          'proto': '*',
          'src': ['autogroup:internet'],
          'dst': ['*:*'],
        },
        hosts: hosts,
        groups: groups,
      ),
      isNotEmpty,
    );
    expect(
      validateAclRule(
        {
          'action': 'accept',
          'proto': '*',
          'src': ['yecao-hk'],
          'dst': ['*:*'],
        },
        hosts: hosts,
        groups: groups,
      ),
      isNotEmpty,
    );
  });

  testWidgets(
    'unified ACL rule dialog picks valid selectors, edits per-target port, and writes drop action',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1280, 900));
      addTearDown(() => tester.binding.setSurfaceSize(null));

      Json? saved;
      await tester.pumpWidget(
        _wrap(
          Builder(
            builder: (context) => FilledButton(
              onPressed: () async {
                saved = await showAclRuleDialog(
                  context,
                  members: members,
                  groups: groups,
                  hosts: hosts,
                );
              },
              child: const Text('Open'),
            ),
          ),
        ),
      );

      await tester.tap(find.text('Open'));
      await tester.pumpAndSettle();

      // autogroup:internet appears only once (in Dst, never in Src).
      expect(find.textContaining('autogroup:internet'), findsOneWidget);

      // Select Deny action -> must write 'drop', not 'deny'.
      await tester.tap(find.text('Deny'));
      await tester.pumpAndSettle();

      // Toggle member in Src and host alias in Dst, then customize Dst port with preset.
      final srcChip = find.text('yecao-hk · 10.77.77.2').first;
      await tester.ensureVisible(srcChip);
      await tester.tap(srcChip);
      await tester.pumpAndSettle();
      final portPreset = find.text('HTTPS 443');
      await tester.ensureVisible(portPreset);
      await tester.tap(portPreset);
      await tester.pumpAndSettle();
      final dstHost = find.text('home-lan · 192.168.1.0/24').last;
      await tester.ensureVisible(dstHost);
      await tester.tap(dstHost);
      await tester.pumpAndSettle();

      await tester.tap(find.text('Save'));
      await tester.pumpAndSettle();

      expect(saved, {
        'action': 'drop',
        'proto': 'tcp',
        'src': ['node:1'],
        'dst': ['home-lan:443'],
      });
    },
  );

  testWidgets(
    'StudioAclTab formats nodekey rules, applies one-way isolation prepend, and opens connectivity simulator',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1280, 900));
      addTearDown(() => tester.binding.setSurfaceSize(null));

      final policy = <String, dynamic>{
        'members': members,
        'acl': {
          'groups': groups,
          'hosts': hosts,
          'acls': [
            {
              'action': 'accept',
              'proto': 'udp',
              'src': ['nodekey:$nkA'],
              'dst': ['nodekey:$nkB:53'],
            },
          ],
        },
      };

      await tester.pumpWidget(
        _wrap(
          StatefulBuilder(
            builder: (context, setState) => StudioAclTab(
              rules: readAclRules(policy),
              groups: readAclGroups(policy),
              hosts: readAclHosts(policy),
              members: readPolicyMembers(policy),
              policy: policy,
              query: '',
              onQueryChanged: (_) {},
              mutatePolicy: (fn) => setState(() => fn(policy)),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('yecao-hk (node:1)'), findsOneWidget);
      expect(find.text('trusted-node:53'), findsOneWidget);

      // Quick rule wizard one-way isolation prepends drop and appends accept.
      await tester.tap(find.text('Quick rule wizard'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Add rules'));
      await tester.pumpAndSettle();

      final rules = readAclRules(policy);
      expect(rules.length, 3);
      expect(rules.first['action'], 'drop');
      expect(rules.last['action'], 'accept');

      // Open local connectivity matrix simulator.
      await tester.tap(find.text('Test connectivity'));
      await tester.pumpAndSettle();
      expect(find.text('Policy connectivity simulator'), findsOneWidget);
    },
  );

  testWidgets(
    'protocol round-trip preserves ports, intermediate port edits do not stall, and bare destinations validate',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1280, 900));
      addTearDown(() => tester.binding.setSurfaceSize(null));

      // Bare destinations pass validation while invalid ports fail.
      for (final dst in const [
        'node:1',
        '10.77.77.2',
        '2001:db8::1',
        'autogroup:internet',
        'home-lan',
      ]) {
        expect(
          validateAclRule(
            {
              'action': 'accept',
              'proto': '*',
              'src': ['*'],
              'dst': [dst],
            },
            hosts: hosts,
            groups: groups,
          ),
          isEmpty,
          reason: dst,
        );
      }

      // Preview honors CIDR drop and numeric protocol '6' (TCP).
      final simPolicy = <String, dynamic>{
        'members': members,
        'acl': {
          'groups': groups,
          'hosts': hosts,
          'acls': [
            {
              'action': 'drop',
              'proto': '6',
              'src': ['10.77.77.0/24'],
              'dst': ['10.77.77.3:443'],
            },
            {
              'action': 'accept',
              'proto': '*',
              'src': ['*'],
              'dst': ['*:*'],
            },
          ],
        },
      };
      final simRows = evaluateAccessMatrix(
        simPolicy,
        null,
        srcSelector: 'node:1',
        dstTarget: 'nodekey:$nkB',
        proto: 'tcp',
        port: '443',
      );
      expect(simRows.single.draft?.allowed, isFalse);
      expect(simRows.single.draft?.ruleIndex, 1);

      Json? saved;
      await tester.pumpWidget(
        _wrap(
          Builder(
            builder: (context) => FilledButton(
              onPressed: () async {
                saved = await showAclRuleDialog(
                  context,
                  existing: {
                    'action': 'accept',
                    'proto': 'tcp',
                    'src': ['node:1'],
                    'dst': ['home-lan:443'],
                  },
                  members: members,
                  groups: groups,
                  hosts: hosts,
                );
              },
              child: const Text('Edit'),
            ),
          ),
        ),
      );

      await tester.tap(find.text('Edit'));
      await tester.pumpAndSettle();

      // Switch TCP -> ICMP -> TCP: port :443 must survive.
      await tester.tap(find.text('ICMP'));
      await tester.pumpAndSettle();
      expect(find.text('home-lan:*'), findsOneWidget);
      await tester.tap(find.text('TCP'));
      await tester.pumpAndSettle();
      expect(find.text('home-lan:443'), findsOneWidget);

      // Select Dst chip and type intermediate '443,' then '443,80'.
      final chip = find.text('home-lan:443').last;
      await tester.ensureVisible(chip);
      await tester.tap(chip);
      await tester.pumpAndSettle();

      final portField = find.widgetWithText(TextField, '443');
      await tester.enterText(portField, '443,');
      await tester.pumpAndSettle();
      expect(find.text('Invalid port "443,"'), findsOneWidget);

      await tester.enterText(find.widgetWithText(TextField, '443,'), '443,80');
      await tester.pumpAndSettle();
      expect(find.text('home-lan:443,80'), findsOneWidget);

      await tester.tap(find.text('Save'));
      await tester.pumpAndSettle();
      expect(saved?['dst'], ['home-lan:443,80']);
    },
  );

  testWidgets(
    'showGroupDialog unchecks nodekey-stored member cleanly and simulator honors Saved draft label',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1280, 900));
      addTearDown(() => tester.binding.setSurfaceSize(null));

      final policy = <String, dynamic>{
        'members': members,
        'acl': {
          'groups': groups,
          'hosts': hosts,
          'acls': [
            {
              'action': 'accept',
              'proto': '*',
              'src': ['*'],
              'dst': ['*:*'],
            },
          ],
        },
      };

      ({String name, List<String> members})? groupOut;
      await tester.pumpWidget(
        _wrap(
          Builder(
            builder: (context) => Column(
              children: [
                FilledButton(
                  onPressed: () async {
                    groupOut = await showGroupDialog(
                      context,
                      existingName: 'group:ops',
                      existingMembers: ['nodekey:$nkA', 'tag:admin'],
                      policyMembers: members,
                    );
                  },
                  child: const Text('Group'),
                ),
                FilledButton(
                  onPressed: () => showAccessMatrixDialog(
                    context,
                    policy: policy,
                    basePolicy: policy,
                    basePolicyLabel: 'Saved draft',
                  ),
                  child: const Text('Matrix'),
                ),
              ],
            ),
          ),
        ),
      );

      await tester.tap(find.text('Group'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('yecao-hk (node:1)'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Continue'));
      await tester.pumpAndSettle();
      expect(groupOut?.members, ['tag:admin']);

      await tester.tap(find.text('Matrix'));
      await tester.pumpAndSettle();
      expect(find.text('Saved draft: Allow'), findsWidgets);
    },
  );

  testWidgets(
    'padded protocol 006 keeps ports, unchanged nodekey group keeps nodekey, and dual-stack preview separates IPv4/IPv6',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1280, 900));
      addTearDown(() => tester.binding.setSurfaceSize(null));

      // 1. Padded protocol '006' preserves :443 on save.
      expect(usesBusinessPorts('006'), isTrue);
      expect(protoMatches('006', 'tcp'), isTrue);

      Json? saved;
      ({String name, List<String> members})? groupOut;
      await tester.pumpWidget(
        _wrap(
          Builder(
            builder: (context) => Column(
              children: [
                FilledButton(
                  onPressed: () async {
                    saved = await showAclRuleDialog(
                      context,
                      existing: {
                        'action': 'accept',
                        'proto': '006',
                        'src': ['node:1'],
                        'dst': ['node:1:443'],
                      },
                      members: members,
                      groups: groups,
                      hosts: hosts,
                    );
                  },
                  child: const Text('Edit006'),
                ),
                FilledButton(
                  onPressed: () async {
                    groupOut = await showGroupDialog(
                      context,
                      existingName: 'group:ops',
                      existingMembers: ['nodekey:$nkA', 'tag:admin'],
                      policyMembers: members,
                    );
                  },
                  child: const Text('GroupKeep'),
                ),
              ],
            ),
          ),
        ),
      );

      await tester.tap(find.text('Edit006'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Save'));
      await tester.pumpAndSettle();
      expect(saved?['dst'], ['node:1:443']);

      // 2. Unchanged group member preserves original nodekey:<hex>.
      await tester.tap(find.text('GroupKeep'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Continue'));
      await tester.pumpAndSettle();
      expect(groupOut?.members, ['nodekey:$nkA', 'tag:admin']);

      // 3. Dual-stack evaluateAccessMatrix isolates IPv4 and IPv6 rows.
      final dualPolicy = <String, dynamic>{
        'members': [
          {
            'id': 1,
            'name': 'edge-hk',
            'ipv4': '10.77.77.2',
            'ipv6': 'fd4a::2',
            'nodeKey': 'nodekey:$nkA',
          },
          {
            'id': 2,
            'name': 'peer-dual',
            'ipv4': '10.77.77.3',
            'ipv6': 'fd4a::3',
            'nodeKey': 'nodekey:$nkB',
          },
        ],
        'acl': {
          'groups': <String, dynamic>{},
          'hosts': <String, dynamic>{},
          'acls': [
            {
              'action': 'accept',
              'proto': 'tcp',
              'src': ['fd4a::/64'],
              'dst': ['[fd4a::3]:443'],
            },
          ],
        },
      };
      final rows = evaluateAccessMatrix(
        dualPolicy,
        null,
        srcSelector: 'node:1',
        dstTarget: 'node:2',
        proto: 'tcp',
        port: '443',
      );
      final v4 = rows.where((r) => r.ip == '10.77.77.3').single;
      final v6 = rows.where((r) => r.ip == 'fd4a::3').single;
      expect(v4.draft?.allowed, isFalse);
      expect(v6.draft?.allowed, isTrue);
    },
  );

  testWidgets(
    'non-port gre rule preserves existing dst port on unchanged save and ICMP preview scopes 58 to IPv6',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1280, 900));
      addTearDown(() => tester.binding.setSurfaceSize(null));

      Json? saved;
      await tester.pumpWidget(
        _wrap(
          Builder(
            builder: (context) => FilledButton(
              onPressed: () async {
                saved = await showAclRuleDialog(
                  context,
                  existing: {
                    'action': 'accept',
                    'proto': 'gre',
                    'src': ['node:1'],
                    'dst': ['node:1:443'],
                  },
                  members: members,
                  groups: groups,
                  hosts: hosts,
                );
              },
              child: const Text('EditGRE'),
            ),
          ),
        ),
      );

      await tester.tap(find.text('EditGRE'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Save'));
      await tester.pumpAndSettle();
      expect(saved?['dst'], ['node:1:443']);

      expect(protoMatches('58', 'icmp', family: 'ipv4'), isFalse);
      expect(protoMatches('58', 'icmp', family: 'ipv6'), isTrue);

      final icmpPolicy = <String, dynamic>{
        'members': [
          {
            'id': 1,
            'name': 'edge-hk',
            'ipv4': '10.77.77.2',
            'ipv6': 'fd4a::2',
            'nodeKey': 'nodekey:$nkA',
          },
          {
            'id': 2,
            'name': 'peer-dual',
            'ipv4': '10.77.77.3',
            'ipv6': 'fd4a::3',
            'nodeKey': 'nodekey:$nkB',
          },
        ],
        'acl': {
          'groups': <String, dynamic>{},
          'hosts': <String, dynamic>{},
          'acls': [
            {'action': 'drop', 'proto': '58', 'src': ['*'], 'dst': ['*:*']},
            {'action': 'accept', 'proto': 'icmp', 'src': ['*'], 'dst': ['*:*']},
          ],
        },
      };
      final rows = evaluateAccessMatrix(
        icmpPolicy,
        null,
        srcSelector: 'node:1',
        dstTarget: 'node:2',
        proto: 'icmp',
        port: '',
      );
      final v4 = rows.where((r) => r.ip == '10.77.77.3').single;
      final v6 = rows.where((r) => r.ip == 'fd4a::3').single;
      expect(v4.draft?.allowed, isTrue);
      expect(v4.draft?.ruleIndex, 2);
      expect(v6.draft?.allowed, isFalse);
      expect(v6.draft?.ruleIndex, 1);
    },
  );
}
