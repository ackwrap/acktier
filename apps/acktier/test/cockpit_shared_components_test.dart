import 'package:acktier_app/acktier.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

void main() {
  testWidgets('CockpitField aligns side-by-side with CockpitSelectField', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(800, 400));
    addTearDown(() => tester.binding.setSurfaceSize(null));

    await tester.pumpWidget(
      MaterialApp(
        theme: ackTierTheme(Brightness.light, platform: TargetPlatform.windows),
        home: Scaffold(
          body: Padding(
            padding: const EdgeInsets.all(16),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              spacing: 12,
              children: [
                const Expanded(
                  child: CockpitField(
                    key: ValueKey('left-field'),
                    label: 'Hostname',
                    hint: 'node-01',
                  ),
                ),
                Expanded(
                  child: CockpitSelectField<String>(
                    key: const ValueKey('right-select'),
                    label: 'Relay mode',
                    value: 'auto',
                    items: const [
                      DropdownMenuItem(value: 'auto', child: Text('Auto')),
                    ],
                    onChanged: (_) {},
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    final leftInput = tester.getRect(find.byType(TextField));
    final rightSelect = tester.getRect(
      find.byType(DropdownButtonFormField<String>),
    );
    expect(leftInput.top, closeTo(rightSelect.top, 1.0));
    expect(leftInput.height, closeTo(rightSelect.height, 1.0));
  });

  testWidgets('CockpitSectionCard renders inset, meta rows, switch & tabs', (
    tester,
  ) async {
    ThemeMode mode = ThemeMode.light;
    Locale locale = const Locale('en');

    await tester.pumpWidget(
      StatefulBuilder(
        builder: (context, setState) => MaterialApp(
          theme: ackTierTheme(Brightness.light, platform: TargetPlatform.windows),
          darkTheme: ackTierTheme(
            Brightness.dark,
            platform: TargetPlatform.windows,
          ),
          themeMode: mode,
          locale: locale,
          localizationsDelegates: GlobalMaterialLocalizations.delegates,
          supportedLocales: const [Locale('en'), Locale('zh')],
          home: AppAppearance(
            setTheme: (next) => setState(() => mode = next),
            setLocale: (next) =>
                setState(() => locale = next ?? const Locale('en')),
            child: Scaffold(
              body: SingleChildScrollView(
                padding: const EdgeInsets.all(16),
                child: Column(
                  spacing: 12,
                  children: [
                    CockpitSectionCard(
                      icon: Icons.tune_rounded,
                      title: 'Settings',
                      children: [
                        const CockpitInsetBox(
                          child: CockpitMetaRow(
                            label: 'Channel',
                            value: 'http://127.0.0.1:41920',
                            monospace: true,
                          ),
                        ),
                        const CockpitNoticeBanner(
                          message: 'Saved cleanly',
                          tone: PillTone.ok,
                        ),
                        CockpitSwitchTile(
                          title: 'UDP',
                          value: true,
                          onChanged: (_) {},
                        ),
                        const CockpitPreferencesSection(showHeader: false),
                      ],
                    ),
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('Settings'), findsOneWidget);
    expect(find.text('Saved cleanly'), findsOneWidget);
    expect(find.widgetWithText(CockpitSwitchTile, 'UDP'), findsOneWidget);

    await tester.tap(find.text('简体中文'));
    await tester.pumpAndSettle();
    expect(find.text('亮色主题'), findsNothing);
    expect(find.text('暗色主题'), findsOneWidget);
  });
}
