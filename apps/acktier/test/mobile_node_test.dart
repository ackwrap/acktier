import 'dart:convert';

import 'package:acktier_app/main.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

void main() {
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
      expect(find.byTooltip('Center administration'), findsOneWidget);
      expect(find.text('Connect VPN'), findsNothing);
      expect(find.textContaining('10.77.77.10'), findsNothing);

      final inputs = find.byType(EditableText);
      await tester.enterText(inputs.at(0), center);
      await tester.enterText(inputs.at(1), 'ackkey-test');
      await tester.tap(find.text('Join network'));
      await tester.pumpAndSettle();
      expect(find.textContaining('Waiting for approval'), findsOneWidget);
      expect(find.text('Connect VPN'), findsNothing);
      expect(connectCalls, 0);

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
  }
}
