import 'package:acktier_app/src/services/center.dart';
import 'package:acktier_app/src/ui/local_node_enrollment.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

void main() {
  testWidgets('supports code-less and with-code join without trust.json', (
    tester,
  ) async {
    const centerUrl = 'https://mesh.example.test:15662';
    const joinCode = 'ackkey-test-code';
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
      return call.method == 'Clipboard.getData' ? {'text': joinCode} : null;
    });
    addTearDown(
      () => messenger.setMockMethodCallHandler(SystemChannels.platform, null),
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
                  builder: (_) => const LocalNodeJoinDialog(
                    serverUrl: centerUrl,
                    hostname: 'test-node',
                  ),
                );
              },
              child: const Text('Open join dialog'),
            ),
          ),
        ),
      ),
    );

    // Code-less join: blank code submits a join request with no trust.json option.
    await tester.tap(find.text('Open join dialog'));
    await tester.pumpAndSettle();
    expect(find.text('Choose trust.json'), findsNothing);
    expect(find.text('Paste invite'), findsNothing);
    expect(find.text('Submit join request'), findsOneWidget);
    await tester.tap(find.widgetWithText(FilledButton, 'Submit join request'));
    await tester.pumpAndSettle();
    expect(submitted, {'serverUrl': centerUrl, 'hostname': 'test-node'});

    // With-code join: pasting a code switches button to Join network and submits authKey.
    submitted = null;
    await tester.tap(find.text('Open join dialog'));
    await tester.pumpAndSettle();
    await tester.tap(find.byTooltip('Paste'));
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(FilledButton, 'Join network'));
    await tester.pumpAndSettle();
    expect(submitted, {
      'serverUrl': centerUrl,
      'authKey': joinCode,
      'hostname': 'test-node',
    });
  });

  testWidgets('plaintext HTTP reminds user to enable Config toggle unless enabled', (
    tester,
  ) async {
    const httpCenter = 'http://192.168.3.157:15662';
    var openedConfig = false;
    Json? submitted;

    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: Builder(
            builder: (context) => Column(
              children: [
                TextButton(
                  onPressed: () async {
                    submitted = await showDialog<Json>(
                      context: context,
                      builder: (_) => LocalNodeJoinDialog(
                        serverUrl: httpCenter,
                        hostname: 'lab-node',
                        allowInsecureHttp: false,
                        onOpenConfig: () => openedConfig = true,
                      ),
                    );
                  },
                  child: const Text('Open strict dialog'),
                ),
                TextButton(
                  onPressed: () async {
                    submitted = await showDialog<Json>(
                      context: context,
                      builder: (_) => const LocalNodeJoinDialog(
                        serverUrl: httpCenter,
                        hostname: 'lab-node',
                        allowInsecureHttp: true,
                      ),
                    );
                  },
                  child: const Text('Open HTTP dialog'),
                ),
              ],
            ),
          ),
        ),
      ),
    );

    // Without allowInsecureHttp, dialog warns and directs user to Config.
    await tester.tap(find.text('Open strict dialog'));
    await tester.pumpAndSettle();
    expect(
      find.text(
        'Plaintext HTTP requires enabling "Allow plaintext HTTP (lab only)" in Config.',
      ),
      findsOneWidget,
    );
    await tester.tap(find.widgetWithText(FilledButton, 'Submit join request'));
    await tester.pumpAndSettle();
    expect(submitted, isNull);
    await tester.tap(find.text('Go to Config'));
    await tester.pumpAndSettle();
    expect(openedConfig, isTrue);

    // With allowInsecureHttp enabled globally, HTTP submission succeeds cleanly.
    await tester.tap(find.text('Open HTTP dialog'));
    await tester.pumpAndSettle();
    expect(find.text('Go to Config'), findsNothing);
    await tester.tap(find.widgetWithText(FilledButton, 'Submit join request'));
    await tester.pumpAndSettle();
    expect(submitted, {
      'serverUrl': httpCenter,
      'hostname': 'lab-node',
      'allowInsecureHttp': true,
    });
  });
}
