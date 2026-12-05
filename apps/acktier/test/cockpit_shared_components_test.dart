import 'package:acktier_app/acktier.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

void main() {
  testWidgets('CockpitField aligns side-by-side with CockpitSelectField', (
    tester,
  ) async {
    final semantics = tester.ensureSemantics();
    final fieldKey = GlobalKey<FormFieldState<String>>();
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
                    fieldKey: fieldKey,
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
    final rightSelectFinder = find.descendant(
      of: find.byKey(const ValueKey('right-select')),
      matching: find.byType(InputDecorator),
    );
    final rightSelect = tester.getRect(rightSelectFinder);
    expect(leftInput.top, closeTo(rightSelect.top, 1.0));
    expect(leftInput.height, closeTo(34.0, 1.0));
    expect(rightSelect.height, closeTo(34.0, 1.0));
    expect(leftInput.height, closeTo(rightSelect.height, 1.0));
    expect(fieldKey.currentState?.value, 'auto');

    try {
      expect(
        tester.getSemantics(find.byType(EditableText)),
        isSemantics(label: 'Hostname\nnode-01', isTextField: true),
      );
      expect(
        tester.getSemantics(rightSelectFinder),
        isSemantics(
          label: 'Relay mode\nAuto',
          isButton: true,
          hasTapAction: true,
        ),
      );
    } finally {
      semantics.dispose();
    }

    await tester.tap(rightSelectFinder);
    await tester.pumpAndSettle();
    final menuItem = find.byType(MenuItemButton).first;
    expect(
      tester.getRect(menuItem).top,
      greaterThanOrEqualTo(rightSelect.bottom),
    );
  });

  testWidgets('desktop dropdown opens upward when there is no room below', (
    tester,
  ) async {
    String? selected;
    await tester.pumpWidget(
      MaterialApp(
        theme: ackTierTheme(Brightness.light, platform: TargetPlatform.windows),
        home: Scaffold(
          body: Align(
            alignment: Alignment.bottomCenter,
            child: Padding(
              padding: const EdgeInsets.only(bottom: 8),
              child: SizedBox(
                width: 260,
                child: CockpitSelectField<String>(
                  label: 'Relay mode',
                  value: 'off',
                  items: const [
                    DropdownMenuItem(value: 'auto', child: Text('Auto')),
                    DropdownMenuItem(value: 'off', child: Text('Off')),
                  ],
                  onChanged: (value) => selected = value,
                ),
              ),
            ),
          ),
        ),
      ),
    );
    final trigger = find.byType(InputDecorator);
    await tester.tap(trigger);
    await tester.pumpAndSettle();
    final item = find.widgetWithText(MenuItemButton, 'Auto');
    expect(tester.getRect(item).bottom, lessThan(tester.getRect(trigger).top));
    await tester.tap(item);
    await tester.pumpAndSettle();
    expect(selected, 'auto');
  });

  testWidgets('switch exposes its name and state in one keyboard stop', (
    tester,
  ) async {
    final semantics = tester.ensureSemantics();
    var enabled = false;
    var nextActivated = false;
    try {
      await tester.pumpWidget(
        MaterialApp(
          theme: ackTierTheme(
            Brightness.light,
            platform: TargetPlatform.windows,
          ),
          home: Scaffold(
            body: StatefulBuilder(
              builder: (context, setState) => Column(
                children: [
                  CockpitSwitchTile(
                    title: 'UDP',
                    value: enabled,
                    onChanged: (value) => setState(() => enabled = value),
                  ),
                  TextButton(
                    onPressed: () => nextActivated = true,
                    child: const Text('Next'),
                  ),
                ],
              ),
            ),
          ),
        ),
      );
      final toggle = find.bySemanticsLabel('UDP');
      expect(
        tester.getSemantics(toggle),
        isSemantics(
          hasToggledState: true,
          isToggled: false,
          hasTapAction: true,
        ),
      );

      await tester.sendKeyEvent(LogicalKeyboardKey.tab);
      await tester.sendKeyEvent(LogicalKeyboardKey.space);
      await tester.pumpAndSettle();
      expect(tester.getSemantics(toggle), isSemantics(isToggled: true));

      await tester.sendKeyEvent(LogicalKeyboardKey.tab);
      await tester.sendKeyEvent(LogicalKeyboardKey.space);
      expect(nextActivated, isTrue);
      expect(enabled, isTrue);
    } finally {
      semantics.dispose();
    }
  });

  testWidgets('metadata wraps a wide service badge below a readable value', (
    tester,
  ) async {
    await tester.pumpWidget(
      MaterialApp(
        home: const Scaffold(
          body: Center(
            child: SizedBox(
              width: 286,
              child: CockpitMetaRow(
                label: 'Local daemon',
                value: 'Running',
                trailing: CockpitStatusPill(
                  label: 'AckTierService · Service stopped',
                  compact: true,
                  maxLines: null,
                ),
              ),
            ),
          ),
        ),
      ),
    );
    final value = tester.getRect(find.byType(SelectableText));
    final badge = tester.getRect(find.byType(CockpitStatusPill));
    final row = tester.getRect(find.byType(CockpitMetaRow));
    expect(value.width, greaterThan(0));
    expect(badge.top, greaterThanOrEqualTo(value.bottom));
    expect(badge.right, lessThanOrEqualTo(row.right));
    expect(tester.takeException(), isNull);
  });

  testWidgets('CockpitSectionCard renders inset, meta rows, switch & tabs', (
    tester,
  ) async {
    ThemeMode mode = ThemeMode.light;
    Locale locale = const Locale('en');

    await tester.pumpWidget(
      StatefulBuilder(
        builder: (context, setState) => MaterialApp(
          theme: ackTierTheme(
            Brightness.light,
            platform: TargetPlatform.windows,
          ),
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
