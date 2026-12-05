import 'dart:io';

import 'package:acktier_app/src/services/center.dart';
import 'package:acktier_app/src/services/enrollment_trust.dart';
import 'package:acktier_app/src/ui/local_node_enrollment.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

void main() {
  for (final useSigningCenter in [true, false]) {
    testWidgets(
      useSigningCenter
          ? 'trusted join keeps the signing center when pasting an invite'
          : 'standard join uses the center from the pasted invite',
      (tester) async {
        const signingCenter = 'https://signer.example.test:15662';
        const inviteCenter = 'https://invite.example.test:15662';
        const inviteCode = 'ackkey-test-invite';
        final temporary = Directory.systemTemp.createTempSync('acktier-join-');
        final trust = EnrollmentTrustStore(
          cache: File('${temporary.path}/trust.json'),
        );
        addTearDown(() {
          trust.dispose();
          temporary.deleteSync(recursive: true);
        });
        final messenger = tester.binding.defaultBinaryMessenger;
        messenger.setMockMethodCallHandler(SystemChannels.platform, (
          call,
        ) async {
          return call.method == 'Clipboard.getData'
              ? {
                  'text':
                      '{"serverUrl":"$inviteCenter","authKey":"$inviteCode"}',
                }
              : null;
        });
        addTearDown(
          () =>
              messenger.setMockMethodCallHandler(SystemChannels.platform, null),
        );
        Json? submitted;

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: Builder(
                builder: (context) => TextButton(
                  onPressed: () async {
                    submitted = await showDialog<Json>(
                      context: context,
                      builder: (_) => LocalNodeJoinDialog(
                        serverUrl: signingCenter,
                        hostname: 'test-node',
                        executable: '',
                        trustStore: trust,
                        useSigningCenter: useSigningCenter,
                      ),
                    );
                  },
                  child: const Text('Open join dialog'),
                ),
              ),
            ),
          ),
        );
        await tester.tap(find.text('Open join dialog'));
        await tester.pumpAndSettle();
        await tester.tap(find.byTooltip('Paste'));
        await tester.pumpAndSettle();
        await tester.tap(find.widgetWithText(FilledButton, 'Join network'));
        await tester.pumpAndSettle();

        expect(
          submitted?['serverUrl'],
          useSigningCenter ? signingCenter : inviteCenter,
        );
        expect(submitted?['authKey'], inviteCode);
      },
    );
  }
}
