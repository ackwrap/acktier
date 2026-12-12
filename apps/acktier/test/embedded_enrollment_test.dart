import 'dart:async';

import 'package:acktier_app/acktier.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

void main() {
  test('host-supplied telemetry resets counters and deduplicates logs', () {
    final buffer = NodeTelemetryBuffer();
    Json status(int rx, {bool authorized = true}) => {
      'state': 'Running',
      'networkAuthorized': authorized,
      'peers': [
        {'nodeKey': 'demo', 'rxBytes': rx, 'txBytes': rx ~/ 2},
      ],
    };
    buffer.recordSample(status(0), sampleAt: Duration.zero);
    buffer.recordSample(status(125000), sampleAt: const Duration(seconds: 1));
    expect(buffer.rxSeries, [1]);
    expect(buffer.txSeries, [.5]);
    final log = {'time': '2026-01-01T00:00:00Z', 'message': 'Synthetic event'};
    buffer.ingestDaemonLogs([log, log]);
    expect(buffer.logs, hasLength(1));
    expect(buffer.recentOverviewEvents().single.message, 'Synthetic event');
    buffer.paused = true;
    buffer.ingestDaemonLogs([
      {'message': 'Paused'},
    ]);
    expect(buffer.logs, hasLength(1));
    buffer.recordSample(status(126000, authorized: false));
    expect(buffer.rxSeries, isEmpty);
    buffer.clearLogs();
    expect(buffer.logs, isEmpty);
    buffer.reset();
    expect(buffer.paused, isFalse);
    buffer.ingestDaemonLogs([log]);
    expect(buffer.logs, hasLength(1));
  });

  test(
    'the public parser extracts invite, code, URL and public trust fields',
    () {
      const trust = '{"publicKey":"demo","minimumVersion":1}';
      const invite =
          '{"acktierInvite":1,"serverUrl":"https://mesh.example.test",'
          '"authKey":"ackkey-synthetic","trust":$trust}';
      final bundle = parseSmartJoinInput(invite);
      expect(bundle.serverUrl, 'https://mesh.example.test');
      expect(bundle.authKey != null && bundle.hasBundledTrust, isTrue);
      expect(bundle.trustJson != null, isTrue);
      expect(parseSmartJoinInput(trust).trustJson != null, isTrue);
      expect(parseSmartJoinInput('ackkey-synthetic').authKey != null, isTrue);
      expect(
        parseSmartJoinInput('https://mesh.example.test').serverUrl,
        isNotNull,
      );
      expect(parseSmartJoinInput('{').isEmpty, isTrue);
    },
  );

  for (final (locale, width) in [('en', 1000.0), ('zh', 430.0)]) {
    testWidgets('embedded join retries in place and can cancel ($locale)', (
      tester,
    ) async {
      await tester.binding.setSurfaceSize(Size(width, 800));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final response = Completer<LocalNodeJoinResult>();
      var submits = 0;
      var cancelled = false;
      var pasteCalls = 0;
      final messenger = tester.binding.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(
        SystemChannels.platform,
        (call) async => call.method == 'Clipboard.getData'
            ? {'text': 'demo clipboard'}
            : null,
      );
      addTearDown(
        () => messenger.setMockMethodCallHandler(SystemChannels.platform, null),
      );
      await tester.pumpWidget(
        MaterialApp(
          locale: Locale(locale),
          supportedLocales: const [Locale('en'), Locale('zh')],
          localizationsDelegates: GlobalMaterialLocalizations.delegates,
          home: Scaffold(
            body: SingleChildScrollView(
              child: LocalNodeJoinForm(
                serverUrl: 'https://mesh.example.test',
                suggestHostname: false,
                onSmartPaste: (_) {
                  pasteCalls++;
                  return parseSmartJoinInput(
                    '{"publicKey":"demo","minimumVersion":1}',
                  );
                },
                onCancel: () => cancelled = true,
                onSubmit: (request) {
                  expect(request.serverUrl, 'https://mesh.example.test');
                  expect(request.hostname, isNull);
                  expect(request.authKey, isNull);
                  expect(request.trustJson != null, isTrue);
                  return ++submits == 1
                      ? response.future
                      : LocalNodeJoinResult.pendingApproval;
                },
              ),
            ),
          ),
        ),
      );
      await tester.tap(find.byIcon(Icons.content_paste_rounded));
      await tester.pumpAndSettle();
      expect(pasteCalls, 1);
      expect(submits, 0);
      final submit = find.byType(FilledButton);
      await tester.tap(submit);
      await tester.pump();
      expect(tester.widget<FilledButton>(submit).onPressed, isNull);
      response.completeError(StateError('backend detail must not be rendered'));
      await tester.pumpAndSettle();
      expect(find.textContaining('backend detail'), findsNothing);
      expect(
        find.text(
          locale == 'zh'
              ? '入网失败，请检查填写的信息后重试。'
              : 'Join failed. Check the details and retry.',
        ),
        findsOneWidget,
      );
      await tester.tap(submit);
      await tester.pumpAndSettle();
      expect(submits, 2);
      expect(
        find.text(locale == 'zh' ? '等待审批' : 'Pending approval'),
        findsOneWidget,
      );
      await tester.tap(
        find.widgetWithText(TextButton, locale == 'zh' ? '取消' : 'Cancel'),
      );
      expect(cancelled, isTrue);
      expect(tester.takeException(), isNull);
    });
  }
}
