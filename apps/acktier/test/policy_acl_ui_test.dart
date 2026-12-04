import 'package:acktier_app/src/services/center.dart';
import 'package:acktier_app/src/services/local_node.dart';
import 'package:acktier_app/src/ui/cockpit_controls.dart';
import 'package:acktier_app/src/ui/cockpit_widgets.dart';
import 'package:acktier_app/src/ui/local_node_lab_view.dart';
import 'package:acktier_app/src/ui/policy_acl_helpers.dart';
import 'package:acktier_app/src/ui/policy_acl_modals.dart';
import 'package:acktier_app/src/ui/policy_studio_acl.dart';
import 'package:acktier_app/src/ui/theme.dart';
import 'package:acktier_app/src/ui/topology_preview.dart';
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

  test('the full mesh preset allows only overlay addresses', () {
    final rule = buildPresetRulePlan(
      scenario: 'mesh',
      source: '*',
      target: '',
    ).append.single;
    expect(validateAclRule(rule), isEmpty);
    final policy = <String, dynamic>{
      'overlay': {
        'ipv4Pool': '10.77.77.0/24',
        'ipv4LastSubnet': '10.77.80.0',
        'ipv6Pool': 'fd4a:9d2e:7c81:77::/64',
      },
      'members': [
        {...members[0], 'ipv6': 'fd4a:9d2e:7c81:77::2'},
        {...members[1], 'ipv4': '10.77.80.3', 'ipv6': 'fd4a:9d2e:7c81:77::80:3'},
      ],
      'acl': {
        'hosts': {...hosts, 'overlay-peer': '10.77.80.3', 'outside': '10.77.81.3'},
        'acls': [rule],
      },
    };
    bool? allowed(String target, {String? family}) =>
        evaluateRuleDecision(policy, 'node:1', target, 'tcp', '443', family: family)
            ?.allowed;

    expect(allowed('nodekey:$nkB', family: 'ipv4'), isTrue);
    expect(allowed('nodekey:$nkB', family: 'ipv6'), isTrue);
    expect(allowed('host:overlay-peer'), isTrue);
    expect(allowed('host:outside'), isFalse);
    expect(allowed('host:home-lan'), isFalse);
    expect(allowed('autogroup:internet'), isFalse);
  });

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
            {
              'action': 'drop',
              'proto': '58',
              'src': ['*'],
              'dst': ['*:*'],
            },
            {
              'action': 'accept',
              'proto': 'icmp',
              'src': ['*'],
              'dst': ['*:*'],
            },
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

  testWidgets(
    'CockpitSearchField aligns to 32px pill height with compact toolbar buttons on desktop',
    (tester) async {
      tester.view.physicalSize = const Size(1280, 900);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      String typed = '';
      await tester.pumpWidget(
        _wrap(
          Builder(
            builder: (context) => Padding(
              padding: const EdgeInsets.all(16),
              child: Wrap(
                spacing: 8,
                runSpacing: 8,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  CockpitSegmentedBar<String>(
                    compact: true,
                    selected: 'all',
                    options: const [
                      (value: 'all', label: 'All'),
                      (value: 'direct', label: 'Direct'),
                    ],
                    onSelected: (_) {},
                  ),
                  CockpitSearchField(
                    value: '',
                    onChanged: (v) => typed = v,
                    hint: 'Filter rules',
                    width: 220,
                  ),
                  OutlinedButton.icon(
                    style: compactCockpitButtonStyle(context),
                    onPressed: () {},
                    icon: const Icon(Icons.auto_fix_high_outlined, size: 16),
                    label: const Text('Wizard'),
                  ),
                  CockpitActionButton(
                    compact: true,
                    icon: Icons.add_rounded,
                    label: 'Add rule',
                    onPressed: () {},
                  ),
                ],
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      final segmentedRect = tester.getRect(
        find.byType(CockpitSegmentedBar<String>),
      );
      final searchRect = tester.getRect(find.byType(CockpitSearchField));
      final outlinedRect = tester.getRect(find.byType(OutlinedButton));
      final actionRect = tester.getRect(find.byType(CockpitActionButton));
      expect(segmentedRect.height, 32.0);
      expect(searchRect.height, 32.0);
      expect(outlinedRect.height, 32.0);
      expect(actionRect.height, 32.0);
      expect(tester.takeException(), isNull);

      await tester.enterText(find.byType(TextFormField), 'tcp');
      expect(typed, 'tcp');
    },
  );

  testWidgets(
    'LocalNodeDiagnosticsTab stacks Discovered candidates directly beneath Peer ping',
    (tester) async {
      tester.view.physicalSize = const Size(1280, 900);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      await tester.pumpWidget(
        _wrap(
          LocalNodeDiagnosticsTab(
            status: const {
              'state': 'Running',
              'networkAuthorized': true,
              'centerRelayConnected': true,
              'transports': {
                'udp': true,
                'hy2': true,
                'anytls': true,
                'tcp': true,
              },
              'peers': [
                {'name': 'yecao-hk', 'ipv4': '10.77.77.2', 'online': true},
              ],
            },
            client: LocalNodeClient(
              baseUrl: 'http://127.0.0.1:41920',
              token: 'test',
            ),
            onRefresh: () {},
          ),
        ),
      );
      await tester.pumpAndSettle();

      final diagCard = tester.getRect(
        find.ancestor(
          of: find.byIcon(Icons.radar_rounded),
          matching: find.byType(Card),
        ),
      );
      final pingCard = tester.getRect(
        find.ancestor(
          of: find.byIcon(Icons.network_ping_rounded),
          matching: find.byType(Card),
        ),
      );
      final dnsCard = tester.getRect(
        find.ancestor(
          of: find.byIcon(Icons.dns_outlined),
          matching: find.byType(Card),
        ),
      );
      final candCard = tester.getRect(
        find.ancestor(
          of: find.byIcon(Icons.settings_ethernet_rounded),
          matching: find.byType(Card),
        ),
      );

      expect(candCard.top - pingCard.bottom, closeTo(12.0, 0.5));
      expect(dnsCard.top - diagCard.bottom, closeTo(12.0, 0.5));
      expect((candCard.left - pingCard.left).abs(), lessThan(0.5));
      expect((dnsCard.left - diagCard.left).abs(), lessThan(0.5));
      expect(candCard.top, lessThan(diagCard.bottom));
      expect(tester.takeException(), isNull);
    },
  );

  testWidgets(
    'TopologyPreview caps height to 340px, collapses overflow peers, zooms, and searches',
    (tester) async {
      tester.view.physicalSize = const Size(1280, 900);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      await tester.pumpWidget(
        _wrap(
          SingleChildScrollView(
            padding: const EdgeInsets.all(16),
            child: TopologyPreview(
              {
                'nodes': [
                  {
                    'key': 'self',
                    'name': 'trusted-node',
                    'ip': '10.77.77.1',
                    'online': true,
                  },
                  for (var i = 1; i <= 6; i++)
                    {
                      'key': 'peer-$i',
                      'name': 'node-peer-$i',
                      'ip': '10.77.77.${i + 1}',
                      'online': true,
                    },
                ],
                'links': [
                  for (var i = 1; i <= 6; i++)
                    {
                      'a': 'self',
                      'b': 'peer-$i',
                      'proto': 'hy2',
                      'rttMs': 10.0 + i,
                    },
                ],
              },
              desktopCenter: (
                origin: Uri.parse('https://124.221.167.73:15662'),
                localNodeKey: 'self',
                relayConnected: true,
                signalingOnly: true,
                relayRttMs: 7.6,
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      final canvas = find.byKey(const ValueKey('mesh-topology-canvas'));
      expect(tester.getSize(canvas).height, 340.0);
      expect(find.text('+3 more nodes · All nodes'), findsOneWidget);
      expect(find.text('100%'), findsOneWidget);

      await tester.tap(find.byTooltip('Zoom in'));
      await tester.pumpAndSettle();
      expect(find.text('120%'), findsOneWidget);

      await tester.tap(find.byTooltip('Reset zoom'));
      await tester.pumpAndSettle();
      expect(find.text('100%'), findsOneWidget);

      await tester.enterText(find.byType(CockpitSearchField), 'node-peer-6');
      await tester.pumpAndSettle();
      expect(find.text('node-peer-6'), findsWidgets);
      expect(find.text('+3 more nodes · All nodes'), findsNothing);

      await tester.tap(find.widgetWithText(OutlinedButton, 'All nodes (7)'));
      await tester.pumpAndSettle();
      await tester.tap(
        find.descendant(
          of: find.byType(AlertDialog),
          matching: find.text('node-peer-1'),
        ),
      );
      await tester.pumpAndSettle();
      final search = find.descendant(
        of: find.byType(CockpitSearchField),
        matching: find.byType(EditableText),
      );
      expect(tester.widget<EditableText>(search).controller.text, isEmpty);
      expect(find.text('+3 more nodes · All nodes'), findsOneWidget);
      expect(tester.takeException(), isNull);
    },
  );

  testWidgets('narrow desktop topology keeps node selection usable', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(248, 900);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    await tester.pumpWidget(
      _wrap(
        SingleChildScrollView(
          child: TopologyPreview(
            {
              'nodes': [
                {
                  'key': 'local',
                  'name': 'local-node',
                  'ip': '10.77.0.1',
                  'online': true,
                },
                {
                  'key': 'peer',
                  'name': 'remote-node',
                  'ip': '10.77.0.2',
                  'online': true,
                },
              ],
              'links': [
                {'a': 'local', 'b': 'peer', 'proto': 'anytls', 'rttMs': 125.1},
              ],
            },
            desktopCenter: (
              origin: Uri.parse('https://example.com'),
              localNodeKey: 'local',
              relayConnected: true,
              signalingOnly: true,
              relayRttMs: 8.0,
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    final list = find.byKey(const ValueKey('mesh-topology-node-list'));
    final peer = find.descendant(
      of: list,
      matching: find.widgetWithText(ListTile, 'remote-node'),
    );
    await tester.ensureVisible(peer);
    await tester.tap(peer);
    await tester.pumpAndSettle();
    final detail = find.byKey(const ValueKey('mesh-topology-detail'));
    expect(
      find.descendant(of: detail, matching: find.text('remote-node')),
      findsOneWidget,
    );
    expect(tester.takeException(), isNull);
  });
}
