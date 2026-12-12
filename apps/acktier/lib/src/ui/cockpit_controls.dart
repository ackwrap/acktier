import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import 'theme.dart';

/// Sets the language of an embedded subtree without changing the host app.
/// To include navigator overlays, use [supportedLocales] and [delegates] on
/// the host's MaterialApp, or place this scope above the navigator.
class AckTierLocaleScope extends StatelessWidget {
  const AckTierLocaleScope({super.key, this.locale, required this.child});

  static const supportedLocales = [Locale('en'), Locale('zh')];
  static const delegates = GlobalMaterialLocalizations.delegates;

  /// Null follows the host. Unsupported languages fall back to English.
  final Locale? locale;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    final requested = locale ?? Localizations.localeOf(context);
    return Localizations.override(
      context: context,
      locale: supportedLocales.firstWhere(
        (item) => item.languageCode == requested.languageCode,
        orElse: () => const Locale('en'),
      ),
      delegates: delegates,
      child: child,
    );
  }
}

class AppAppearance extends InheritedWidget {
  const AppAppearance({
    super.key,
    required this.setTheme,
    required this.setLocale,
    required super.child,
  });

  final ValueChanged<ThemeMode> setTheme;
  final ValueChanged<Locale?> setLocale;

  static AppAppearance? maybeOf(BuildContext context) =>
      context.dependOnInheritedWidgetOfExactType<AppAppearance>();

  @override
  bool updateShouldNotify(AppAppearance oldWidget) => false;
}

/// Only the standalone desktop host supplies update controls.
class AppUpdatePreferences extends InheritedWidget {
  const AppUpdatePreferences({super.key, required this.controls, required super.child});

  final Widget controls;

  static Widget? of(BuildContext context) =>
      context.dependOnInheritedWidgetOfExactType<AppUpdatePreferences>()?.controls;

  @override
  bool updateShouldNotify(AppUpdatePreferences oldWidget) => controls != oldWidget.controls;
}

class CockpitChoice<T> extends StatelessWidget {
  const CockpitChoice({
    super.key,
    required this.label,
    required this.value,
    required this.options,
    required this.onChanged,
  });

  final String label;
  final T value;
  final List<({T value, String label, Color? dot})> options;
  final ValueChanged<T> onChanged;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final theme = Theme.of(context);
    return Semantics(
      label: label,
      child: SizedBox(
        height: 32,
        child: DecoratedBox(
          decoration: BoxDecoration(
            color: p.cardSubtle,
            borderRadius: BorderRadius.circular(999),
            border: Border.all(color: p.border),
          ),
          child: Padding(
            padding: const EdgeInsets.all(2),
            child: Row(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                for (final option in options)
                  _SegmentedOption(
                    label: option.label,
                    dot: option.dot,
                    selected: option.value == value,
                    compact: true,
                    textTheme: theme.textTheme,
                    palette: p,
                    onTap: () => onChanged(option.value),
                  ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

class CockpitSegmentedBar<T> extends StatelessWidget {
  const CockpitSegmentedBar({
    super.key,
    required this.selected,
    required this.options,
    required this.onSelected,
    this.compact = false,
  });

  final T selected;
  final List<({T value, String label})> options;
  final ValueChanged<T> onSelected;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final p = CockpitPalette.of(context);
    return SizedBox(
      height: compact ? 32 : 36,
      child: DecoratedBox(
        decoration: BoxDecoration(
          color: p.cardSubtle,
          borderRadius: BorderRadius.circular(999),
          border: Border.all(color: p.border),
        ),
        child: Padding(
          padding: const EdgeInsets.all(2),
          child: Row(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              for (final option in options)
                _SegmentedOption(
                  label: option.label,
                  selected: option.value == selected,
                  compact: compact,
                  textTheme: theme.textTheme,
                  palette: p,
                  onTap: () => onSelected(option.value),
                ),
            ],
          ),
        ),
      ),
    );
  }
}

class _SegmentedOption extends StatelessWidget {
  const _SegmentedOption({
    required this.label,
    required this.selected,
    required this.compact,
    required this.textTheme,
    required this.palette,
    required this.onTap,
    this.dot,
  });

  final String label;
  final bool selected;
  final bool compact;
  final TextTheme textTheme;
  final CockpitPalette palette;
  final VoidCallback onTap;
  final Color? dot;

  @override
  Widget build(BuildContext context) => DecoratedBox(
    decoration: BoxDecoration(
      color: selected ? palette.card : Colors.transparent,
      borderRadius: BorderRadius.circular(999),
      border: selected ? Border.all(color: palette.teal) : null,
    ),
    child: InkWell(
      onTap: onTap,
      splashFactory: NoSplash.splashFactory,
      overlayColor: const WidgetStatePropertyAll(Colors.transparent),
      borderRadius: BorderRadius.circular(999),
      child: Center(
        widthFactor: 1,
        child: Padding(
          padding: EdgeInsets.symmetric(horizontal: compact ? 10 : 12),
          child: Row(
            mainAxisSize: MainAxisSize.min,
            spacing: 5,
            children: [
              if (dot != null)
                Container(
                  width: 7,
                  height: 7,
                  decoration: BoxDecoration(color: dot, shape: BoxShape.circle),
                ),
              Text(
                label,
                style: textTheme.bodySmall?.copyWith(
                  color: selected ? palette.ink : palette.muted,
                  fontWeight: selected ? FontWeight.w700 : FontWeight.w500,
                ),
              ),
            ],
          ),
        ),
      ),
    ),
  );
}

/// The label describes the theme the button switches to.
class CockpitThemeToggle extends StatelessWidget {
  const CockpitThemeToggle({super.key, this.compact = false});

  final bool compact;

  @override
  Widget build(BuildContext context) {
    final appearance = AppAppearance.maybeOf(context);
    if (appearance == null) return const SizedBox.shrink();
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final p = CockpitPalette.of(context);
    final targetLabel = tr(context, isDark ? 'Light theme' : 'Dark theme');
    final targetIcon = isDark
        ? Icons.wb_sunny_outlined
        : Icons.dark_mode_outlined;
    final nextMode = isDark ? ThemeMode.light : ThemeMode.dark;

    return Tooltip(
      message: '${tr(context, 'Appearance')}: $targetLabel',
      child: OutlinedButton.icon(
        onPressed: () => appearance.setTheme(nextMode),
        style: compact ? compactCockpitButtonStyle(context) : null,
        icon: Icon(targetIcon, size: 15, color: isDark ? p.warn : p.teal),
        label: Text(targetLabel),
      ),
    );
  }
}

class CockpitLanguageButton extends StatelessWidget {
  const CockpitLanguageButton({
    super.key,
    this.fullLabel = false,
    this.onLocaleChanged,
  });

  final bool fullLabel;

  /// The host owns the selected locale. Defaults to [AppAppearance.setLocale].
  final ValueChanged<Locale>? onLocaleChanged;

  @override
  Widget build(BuildContext context) {
    final change = onLocaleChanged ?? AppAppearance.maybeOf(context)?.setLocale;
    if (change == null) return const SizedBox.shrink();
    final isZh = Localizations.localeOf(context).languageCode == 'zh';
    final p = CockpitPalette.of(context);
    final label = fullLabel
        ? (isZh ? '切换到 English' : '切换到 简体中文')
        : (isZh ? 'EN' : '中文');

    return Tooltip(
      message: tr(context, 'Switch language'),
      child: OutlinedButton.icon(
        onPressed: () => change(Locale(isZh ? 'en' : 'zh')),
        style: compactCockpitButtonStyle(context),
        icon: Icon(Icons.translate_rounded, size: 15, color: p.teal),
        label: Text(label),
      ),
    );
  }
}
