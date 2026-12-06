import 'dart:convert';

import 'package:acktier_app/acktier.dart';
import 'package:acktier_app/main.dart';
import 'package:acktier_app/src/services/invite_bundle.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

void main() {
  testWidgets('mobile pairing keeps ownership when local enrollment is busy', (
    tester,
  ) async {
    const channel = MethodChannel('com.ackwrap.acktier/vpn');
    const center = 'https://center.example:8443';
    final actions = <String>[];
    final status = <String, Object?>{
      'ready': true,
      'serverUrl': 'https://other.example:8443',
    };
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(channel, (call) async {
      if (call.method == 'status') return jsonEncode(status);
      final args = call.arguments as Map;
      final action = args['action'] as String;
      if (action == 'loadTransportListeners') {
        return jsonEncode({
          'status': status,
          'data': {
            for (final protocol in ['udp', 'hy2', 'anytls', 'tcp'])
              protocol: '0.0.0.0:0',
          },
        });
      }
      actions.add(action);
      if (action == 'trustedPair') {
        status['trusted'] = {
          'paired': true,
          'directory': '/private/trusted-node',
          'centerUrl': center,
          'version': 1,
          'policy': {
            'members': <Object?>[],
            'acl': {'acls': <Object?>[]},
          },
        };
      }
      if (action == 'trustedJoinLocal') {
        throw PlatformException(code: 'vpn_enrollment_busy');
      }
      return jsonEncode({'status': status, 'data': <Object?>[]});
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
    addTearDown(() => debugDefaultTargetPlatformOverride = null);
    await tester.binding.setSurfaceSize(const Size(440, 960));
    addTearDown(() => tester.binding.setSurfaceSize(null));

    await tester.pumpWidget(const AckTierApp());
    await tester.pumpAndSettle();
    await tester.tap(find.text('Config'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Pair this node'));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.descendant(
        of: find.widgetWithText(CockpitField, 'Node control URL'),
        matching: find.byType(TextFormField),
      ),
      center,
    );
    await tester.enterText(
      find.descendant(
        of: find.widgetWithText(CockpitField, 'Pairing code'),
        matching: find.byType(TextField),
      ),
      'a' * 32,
    );
    await tester.tap(find.text('Pair this node'));
    await tester.pumpAndSettle();

    expect(actions.take(2), ['trustedPair', 'trustedJoinLocal']);
    expect(find.text('Policy'), findsOneWidget);
    expect(
      find.textContaining('Node paired; local enrollment is incomplete.'),
      findsOneWidget,
    );
    await tester.tap(find.text('Config'));
    await tester.pumpAndSettle();
    expect(find.text('Finish local setup'), findsOneWidget);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  for (final platform in [TargetPlatform.android, TargetPlatform.iOS]) {
    testWidgets('${platform.name} requires approval before VPN consent', (
      tester,
    ) async {
      const channel = MethodChannel('com.ackwrap.acktier/vpn');
      const center = 'https://center.example:8443';
      final joins = <Map<dynamic, dynamic>>[];
      Map<String, Object?> status = {};
      var connectCalls = 0;
      final messenger = tester.binding.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(channel, (call) async {
        switch (call.method) {
          case 'status':
            return jsonEncode(status);
          case 'join':
            joins.add(call.arguments as Map);
            status = {
              'serverUrl': center,
              'nodeKey': 'nodekey:${'a' * 64}',
              'pending': joins.length == 1,
              'ready': joins.length > 1,
            };
            return jsonEncode(status);
          case 'connect':
            connectCalls++;
            status = {
              ...status,
              'running': true,
              'connected': true,
              'authorized': true,
              'interface': {'ipv4': '10.77.77.10/32'},
            };
            return null;
          default:
            throw MissingPluginException(call.method);
        }
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
      debugDefaultTargetPlatformOverride = platform;
      addTearDown(() => debugDefaultTargetPlatformOverride = null);
      await tester.binding.setSurfaceSize(const Size(440, 960));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.pumpWidget(const AckTierApp());
      await tester.pumpAndSettle();
      expect(find.byTooltip('Center administration'), findsNothing);
      expect(find.text('Connect VPN'), findsNothing);
      expect(find.textContaining('10.77.77.10'), findsNothing);

      final inputs = find.byType(EditableText);
      await tester.enterText(inputs.at(0), center);
      final keyless = platform == TargetPlatform.android;
      if (!keyless) await tester.enterText(inputs.at(1), 'ackkey-test');
      await tester.pump();
      final joinButton = find.text(
        keyless ? 'Submit join request' : 'Join network',
      );
      await tester.ensureVisible(joinButton);
      await tester.pumpAndSettle();
      await tester.tap(joinButton);
      await tester.pumpAndSettle();
      expect(joins.single['authKey'], keyless ? '' : 'ackkey-test');
      expect(find.textContaining('Waiting for approval'), findsOneWidget);
      expect(find.text('This device public key'), findsOneWidget);
      expect(find.text('Connect VPN'), findsNothing);
      expect(connectCalls, 0);

      await tester.ensureVisible(find.text('Retry enrollment'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Retry enrollment'));
      await tester.pumpAndSettle();
      expect(joins.last['authKey'], isEmpty);
      expect(find.text('Connect VPN'), findsOneWidget);
      expect(find.textContaining('10.77.77.10'), findsNothing);

      await tester.tap(find.text('Connect VPN'));
      await tester.pumpAndSettle();
      expect(connectCalls, 1);
      expect(find.text('IPv4: 10.77.77.10'), findsOneWidget);
      expect(find.text('Disconnect'), findsOneWidget);

      status = {
        ...status,
        'ready': false,
        'pending': true,
        'authorized': false,
      };
      await tester.tap(find.text('Refresh'));
      await tester.pumpAndSettle();
      expect(find.text('VPN connected'), findsNothing);
      expect(find.text('IPv4: 10.77.77.10'), findsNothing);
      expect(find.text('Connect VPN'), findsNothing);

      await tester.pumpWidget(const SizedBox.shrink());
    });

    testWidgets(
      '${platform.name} supports multi-tab peers ping, smart invite paste, and trusted node studio',
      (tester) async {
        const channel = MethodChannel('com.ackwrap.acktier/vpn');
        const center = 'https://mesh.example.com:8443';
        String? importedTrust;
        var pingTargets = <String>[];
        final transportUpdates = <(String, String)>[];
        var publishedPolicies = <String>[];
        Map<String, Object?> status = {
          'ready': true,
          'pending': false,
          'serverUrl': center,
          'running': true,
          'connected': true,
          'authorized': true,
          'interface': {
            'ipv4': '10.77.0.8/32',
            'routes': ['192.168.10.0/24'],
          },
          'nodeStatus': {
            'state': 'Running',
            'networkAuthorized': true,
            'selfName': 'mobile-owner',
            'ipv4': '10.77.0.8',
            'centerRelayRttMs': 19.2,
            'relayConnected': true,
            'activeProtocols': {'hy2': '41641', 'tcp': '41642'},
            'nat': {
              'type': 'port-restricted-cone',
              'mapping': 'endpoint-independent',
              'filtering': 'port-restricted',
              'publicUdpAddr': '198.51.100.8:41641',
            },
            'peerRelayedBytes': 1024,
            'peers': [
              {
                'nodeKey': 'nodekey:peer1',
                'nodePublicKey': 'nodekey:${'a' * 64}',
                'peerTransport': 'hy2',
                'name': 'tokyo-gw',
                'ipv4': '10.77.0.2',
                'online': true,
                'activePath': 'direct-hy2',
                'rttMillis': 22.5,
                'lossRate': 0.0625,
                'pathDelivery': {'sentMbps': 16, 'deliveredMbps': 1.6},
                'rxBytes': 4096,
                'txBytes': 2048,
              },
            ],
          },
          'trusted': {
            'paired': true,
            'directory': '/private/trusted-node',
            'version': 4,
            'networkId': 'net-mobile',
            'publicKey': 'f' * 64,
            'centerUrl': center,
            'expiresAt': '2027-06-01T00:00:00Z',
            'trustJson': '{"publicKey":"${'f' * 64}","minimumVersion":4}',
            'policy': {
              'members': [
                {
                  'nodeKey': 'nodekey:${'a' * 64}',
                  'name': 'tokyo-gw',
                  'ipv4': '10.77.0.2',
                  'routes': ['192.168.40.0/24'],
                },
                {
                  'nodeKey': 'nodekey:${'b' * 64}',
                  'name': 'mobile-owner',
                  'ipv4': '10.77.0.8',
                },
              ],
              'acl': {'acls': <Object?>[]},
              'dns': {'enableMagicDNS': true, 'magicDNSSuffix': 'ack.internal'},
            },
          },
        };

        final messenger = tester.binding.defaultBinaryMessenger;
        messenger.setMockMethodCallHandler(channel, (call) async {
          switch (call.method) {
            case 'status':
              return jsonEncode(status);
            case 'importTrust':
              importedTrust = call.arguments as String;
              status = {...status, 'trustImported': true};
              return jsonEncode(status);
            case 'rpc':
              final args = call.arguments as Map;
              final action = args['action'] as String;
              switch (action) {
                case 'ping':
                  pingTargets.add(args['target'] as String);
                  return jsonEncode({
                    'status': status,
                    'data': {'rttMillis': 146.8, 'via': 'relay'},
                  });
                case 'setPeerTransport':
                  transportUpdates.add((
                    args['target'] as String,
                    args['peerTransport'] as String,
                  ));
                  return jsonEncode({'status': status});
                case 'trustedRequests':
                  return jsonEncode({'status': status, 'data': <Object?>[]});
                case 'trustedNodes':
                  return jsonEncode({'status': status, 'data': <Object?>[]});
                case 'trustedKeyList':
                  return jsonEncode({'status': status, 'data': <Object?>[]});
                case 'trustedApply':
                  final trusted = args['trusted'] as Map;
                  final rawPolicy = trusted['policy'] as String;
                  publishedPolicies.add(rawPolicy);
                  final tn = Map<String, Object?>.from(
                    status['trusted'] as Map,
                  );
                  tn['version'] = (tn['version'] as int) + 1;
                  tn['policy'] = jsonDecode(rawPolicy);
                  status = {...status, 'trusted': tn};
                  return jsonEncode({
                    'status': status,
                    'data': {'message': 'Published signed policy v${tn['version']}.'},
                  });
                case 'savePreferences':
                  return jsonEncode({'status': status});
                default:
                  return jsonEncode({'status': status});
              }
            default:
              throw MissingPluginException(call.method);
          }
        });
        addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
        debugDefaultTargetPlatformOverride = platform;
        addTearDown(() => debugDefaultTargetPlatformOverride = null);
        await tester.binding.setSurfaceSize(const Size(440, 960));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        await tester.pumpWidget(const AckTierApp());
        await tester.pumpAndSettle();

        // Overview shows connected IP, subnets pill, and unlocked Policy tab in NavigationBar
        expect(find.text('IPv4: 10.77.0.8'), findsOneWidget);
        expect(find.text('1 subnets'), findsOneWidget);
        expect(find.text('Policy'), findsOneWidget);
        expect(find.text('Center relay RTT'), findsOneWidget);
        expect(find.text('19.2 ms'), findsWidgets);
        expect(
          find.text('Local IPv4 NAT: Port-restricted cone NAT'),
          findsOneWidget,
        );

        await tester.tap(find.text('Diagnostics'));
        await tester.pumpAndSettle();
        expect(find.text('Source port restricted'), findsOneWidget);

        // Switch to Nodes tab and ping peer
        await tester.tap(find.text('Nodes'));
        await tester.pumpAndSettle();
        expect(find.text('tokyo-gw'), findsOneWidget);
        expect(find.text('Hysteria 2'), findsOneWidget);
        expect(
          find.text('Sent / delivered: 16.00 / 1.60 Mbps'),
          findsOneWidget,
        );
        await tester.tap(find.text('Ping'));
        await tester.pumpAndSettle();
        expect(pingTargets, ['10.77.0.2']);
        expect(find.text('22.5 ms'), findsOneWidget);
        expect(find.text('Last Ping: relay · 146.8 ms'), findsOneWidget);
        final protocol = find.byKey(const ValueKey('peer-transport'));
        await tester.ensureVisible(protocol);
        await tester.pumpAndSettle();
        await tester.tap(protocol);
        await tester.pumpAndSettle();
        await tester.tap(find.text('TCP').last);
        await tester.pumpAndSettle();
        expect(transportUpdates, [('nodekey:${'a' * 64}', 'tcp')]);

        // Switch to Policy tab on mobile (Trusted Node unlocked!) and publish policy
        await tester.tap(find.text('Policy'));
        await tester.pumpAndSettle();
        expect(find.text('Signed'), findsOneWidget);
        expect(find.text('v4'), findsNothing);
        expect(find.text('Copy trust.json'), findsOneWidget);
        final members = find.descendant(
          of: find.byType(TabBar),
          matching: find.textContaining('Members & routes'),
        );
        await tester.ensureVisible(members);
        await tester.tap(members);
        await tester.pumpAndSettle();
        final exitSetup = find
            .widgetWithText(TextButton, 'Set up IPv4 exit')
            .first;
        await Scrollable.ensureVisible(
          tester.element(exitSetup),
          alignment: .3,
        );
        await tester.pumpAndSettle();
        await tester.tap(exitSetup);
        await tester.pumpAndSettle();
        final applyBtn = find.widgetWithText(FilledButton, 'Apply & publish');
        expect(tester.widget<FilledButton>(applyBtn).onPressed, isNull);
        expect(find.widgetWithText(CheckboxListTile, 'tokyo-gw'), findsNothing);
        await tester.tap(find.widgetWithText(CheckboxListTile, 'mobile-owner'));
        await tester.pumpAndSettle();
        await tester.tap(applyBtn);
        await tester.pumpAndSettle();
        expect(publishedPolicies, hasLength(1));

        Future<void> openDns() async {
          final tab = find.widgetWithText(Tab, 'DNS & STUN');
          await tester.ensureVisible(tab);
          await tester.tap(tab);
          await tester.pumpAndSettle();
        }

        await openDns();
        final dns = find.descendant(
          of: find.widgetWithText(CockpitField, 'Base domain suffix'),
          matching: find.byType(TextField),
        );
        await tester.ensureVisible(dns);
        await tester.enterText(dns, 'draft.test');
        await tester.pumpAndSettle();
        await tester.tap(find.text('Overview'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Policy'));
        await tester.pumpAndSettle();
        await openDns();
        expect(tester.widget<TextField>(dns).controller!.text, 'draft.test');
        await tester.tap(find.text('Publish network policy').first);
        await tester.pumpAndSettle();
        await tester.tap(find.text('Continue'));
        await tester.pumpAndSettle();
        expect(publishedPolicies, hasLength(2));
        expect(publishedPolicies.last, contains('draft.test'));
        final published = jsonDecode(publishedPolicies.last) as Map;
        expect(published['members'][0]['routes'], [
          '192.168.40.0/24',
          '0.0.0.0/0',
        ]);
        expect(published['acl']['acls'], [
          {
            'action': 'accept',
            'proto': '*',
            'src': ['nodekey:${'b' * 64}'],
            'dst': ['autogroup:internet:*'],
          },
          {
            'action': 'accept',
            'proto': 'udp',
            'src': ['nodekey:${'b' * 64}'],
            'dst': ['10.77.0.2:53'],
          },
        ]);

        // Verify invite helper round-trip
        final invite = formatClientInvite(
          serverUrl: center,
          authKey: 'ackkey-invite-123',
          trustJson: '{"publicKey":"${'f' * 64}","minimumVersion":4}',
        );
        final parsed = parseSmartJoinInput(invite);
        expect(parsed.serverUrl, center);
        expect(parsed.authKey, 'ackkey-invite-123');
        expect(parsed.trustJson, isNotNull);
        expect(importedTrust, isNull);

        await tester.pumpWidget(const SizedBox.shrink());
      },
    );
  }
}
