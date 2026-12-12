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

  testWidgets('host switches only the embedded locale without losing input', (
    tester,
  ) async {
    Locale? locale;
    LocalNodeJoinRequest? submitted;
    await tester.pumpWidget(
      MaterialApp(
        locale: const Locale('en'),
        home: Scaffold(
          body: Column(
            children: [
              Builder(
                builder: (context) => Text(
                  'host: ${Localizations.localeOf(context).languageCode}',
                ),
              ),
              StatefulBuilder(
                builder: (context, update) => AckTierLocaleScope(
                  locale: locale,
                  child: Column(
                    children: [
                      CockpitLanguageButton(
                        onLocaleChanged: (next) => update(() => locale = next),
                      ),
                      LocalNodeJoinForm(
                        serverUrl: 'https://mesh.example.test',
                        suggestHostname: false,
                        onSubmit: (request) {
                          submitted = request;
                          return LocalNodeJoinResult.pendingApproval;
                        },
                      ),
                    ],
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('Submit join request'), findsOneWidget);
    await tester.enterText(
      find.descendant(
        of: find.byType(LocalNodeEnrollmentCodeField),
        matching: find.byType(EditableText),
      ),
      'ackkey-demo',
    );
    await tester.tap(find.byType(CockpitLanguageButton));
    await tester.pumpAndSettle();
    expect(locale, const Locale('zh'));
    expect(find.text('host: en'), findsOneWidget);
    expect(find.textContaining('本机将自动上线'), findsOneWidget);
    await tester.tap(find.byType(FilledButton));
    await tester.pumpAndSettle();
    expect(submitted?.authKey, 'ackkey-demo');
    expect(find.text('等待审批'), findsOneWidget);
    await tester.tap(find.byType(CockpitLanguageButton));
    await tester.pumpAndSettle();
    expect(locale, const Locale('en'));
    expect(find.text('Pending approval'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  for (final locale in ['en', 'zh']) {
    for (final width in [390.0, 1200.0]) {
      testWidgets('enrollment code help in field and form ($locale, $width)', (
        tester,
      ) async {
        await tester.binding.setSurfaceSize(Size(width, 800));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        final controller = TextEditingController();
        addTearDown(controller.dispose);
        final custom = locale == 'zh'
            ? '管理员批准后，请再次启动组网'
            : 'Start networking again after administrator approval.';
        final blankHint = locale == 'zh' ? '留空入网码' : 'Leave the code blank';
        final codeHint = locale == 'zh'
            ? '本机将自动上线'
            : 'comes online automatically';
        LocalNodeJoinRequest? submitted;
        Future<void> mount(Widget child) async {
          await tester.pumpWidget(
            MaterialApp(
              locale: Locale(locale),
              supportedLocales: const [Locale('en'), Locale('zh')],
              localizationsDelegates: GlobalMaterialLocalizations.delegates,
              home: Scaffold(body: SingleChildScrollView(child: child)),
            ),
          );
          await tester.pumpAndSettle();
        }

        Widget field({
          String? help,
          bool visible = true,
          bool signing = false,
        }) => LocalNodeEnrollmentCodeField(
          controller: controller,
          helperText: help,
          showHelperText: visible,
          useSigningTrust: signing,
        );
        await mount(field());
        expect(find.textContaining(blankHint), findsOneWidget);
        controller.text = 'ackkey-demo';
        await tester.pumpAndSettle();
        expect(find.textContaining(codeHint), findsOneWidget);
        await mount(field(help: custom, signing: true));
        expect(find.text(custom), findsOneWidget);
        final codeField = find.byType(LocalNodeEnrollmentCodeField);
        final height = tester.getSize(codeField).height;
        await mount(field(help: custom, visible: false, signing: true));
        expect(find.text(custom), findsNothing);
        expect(tester.getSize(codeField).height, lessThan(height));
        await mount(field(help: '  '));
        expect(
          tester.widget<CockpitField>(find.byType(CockpitField)).helperText,
          isNull,
        );

        Widget form({bool visible = true}) => LocalNodeJoinForm(
          serverUrl: 'https://mesh.example.test',
          suggestHostname: false,
          helperText: custom,
          showHelperText: visible,
          onSubmit: (request) {
            submitted = request;
            return LocalNodeJoinResult.pendingApproval;
          },
        );
        await mount(form());
        expect(find.text(custom), findsOneWidget);
        expect(find.textContaining(blankHint), findsNothing);
        await tester.enterText(
          find.descendant(of: codeField, matching: find.byType(EditableText)),
          'ackkey-demo',
        );
        await tester.pumpAndSettle();
        expect(find.text(custom), findsOneWidget);
        expect(find.textContaining(codeHint), findsNothing);
        await mount(form(visible: false));
        expect(find.text(custom), findsNothing);
        expect(find.textContaining(codeHint), findsNothing);
        await tester.tap(find.byType(FilledButton));
        await tester.pumpAndSettle();
        expect(submitted?.authKey, 'ackkey-demo');
        expect(
          find.text(locale == 'zh' ? '等待审批' : 'Pending approval'),
          findsOneWidget,
        );
        await mount(form());
        expect(find.text(custom), findsOneWidget);
        expect(find.textContaining(blankHint), findsNothing);
        expect(tester.takeException(), isNull);
      });
    }
  }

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
