import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart';

const double desktopContentWidth = 1480;
const double desktopGutter = 20;
const double nodeWorkbenchWidth = 1312;
const double nodeWorkbenchGutter = 24;

bool isDesktopConsole(BuildContext context) {
  final platform = Theme.of(context).platform;
  return platform == TargetPlatform.macOS ||
      platform == TargetPlatform.windows ||
      platform == TargetPlatform.linux;
}

bool useWideCockpitLayout(BuildContext context) =>
    isDesktopConsole(context) || MediaQuery.sizeOf(context).width >= 840;

@immutable
class CockpitPalette extends ThemeExtension<CockpitPalette> {
  const CockpitPalette({
    required this.canvas,
    required this.card,
    required this.cardSubtle,
    required this.border,
    required this.borderStrong,
    required this.ink,
    required this.muted,
    required this.teal,
    required this.indigo,
    required this.ok,
    required this.okSoft,
    required this.warn,
    required this.warnSoft,
    required this.danger,
    required this.dangerSoft,
    required this.shadow,
  });

  final Color canvas;
  final Color card;
  final Color cardSubtle;
  final Color border;
  final Color borderStrong;
  final Color ink;
  final Color muted;
  final Color teal;
  final Color indigo;
  final Color ok;
  final Color okSoft;
  final Color warn;
  final Color warnSoft;
  final Color danger;
  final Color dangerSoft;
  final Color shadow;

  static const light = CockpitPalette(
    canvas: Color(0xFFF2F5F9),
    card: Color(0xFFFFFFFF),
    cardSubtle: Color(0xFFF8FAFC),
    border: Color(0xFFE2E8F0),
    borderStrong: Color(0xFFCBD5E1),
    ink: Color(0xFF0F172A),
    muted: Color(0xFF64748B),
    teal: Color(0xFF0F766E),
    indigo: Color(0xFF3B5BDB),
    ok: Color(0xFF0D9488),
    okSoft: Color(0xFFE6F7F3),
    warn: Color(0xFFD97706),
    warnSoft: Color(0xFFFEF3C7),
    danger: Color(0xFFDC2626),
    dangerSoft: Color(0xFFFEE2E2),
    shadow: Color(0x0C0F172A),
  );

  static const dark = CockpitPalette(
    canvas: Color(0xFF0B1118),
    card: Color(0xFF111A24),
    cardSubtle: Color(0xFF16222F),
    border: Color(0xFF213142),
    borderStrong: Color(0xFF31475E),
    ink: Color(0xFFE6EEF6),
    muted: Color(0xFF94A3B8),
    teal: Color(0xFF14B8A6),
    indigo: Color(0xFF60A5FA),
    ok: Color(0xFF34D399),
    okSoft: Color(0xFF112E28),
    warn: Color(0xFFFBBF24),
    warnSoft: Color(0xFF312411),
    danger: Color(0xFFF87171),
    dangerSoft: Color(0xFF33181C),
    shadow: Color(0x38000000),
  );

  static CockpitPalette of(BuildContext context) {
    final theme = Theme.of(context);
    final ext = theme.extension<CockpitPalette>();
    if (ext != null) return ext;
    final colors = theme.colorScheme;
    return CockpitPalette(
      canvas: colors.surface,
      card: colors.surfaceContainerLowest,
      cardSubtle: colors.surfaceContainer,
      border: colors.outlineVariant,
      borderStrong: colors.outline,
      ink: colors.onSurface,
      muted: colors.onSurfaceVariant,
      teal: colors.primary,
      indigo: colors.secondary,
      ok: colors.tertiary,
      okSoft: colors.tertiaryContainer,
      warn: colors.secondary,
      warnSoft: colors.secondaryContainer,
      danger: colors.error,
      dangerSoft: colors.errorContainer,
      shadow: colors.shadow.withValues(alpha: .12),
    );
  }

  @override
  CockpitPalette copyWith({
    Color? canvas,
    Color? card,
    Color? cardSubtle,
    Color? border,
    Color? borderStrong,
    Color? ink,
    Color? muted,
    Color? teal,
    Color? indigo,
    Color? ok,
    Color? okSoft,
    Color? warn,
    Color? warnSoft,
    Color? danger,
    Color? dangerSoft,
    Color? shadow,
  }) => CockpitPalette(
    canvas: canvas ?? this.canvas,
    card: card ?? this.card,
    cardSubtle: cardSubtle ?? this.cardSubtle,
    border: border ?? this.border,
    borderStrong: borderStrong ?? this.borderStrong,
    ink: ink ?? this.ink,
    muted: muted ?? this.muted,
    teal: teal ?? this.teal,
    indigo: indigo ?? this.indigo,
    ok: ok ?? this.ok,
    okSoft: okSoft ?? this.okSoft,
    warn: warn ?? this.warn,
    warnSoft: warnSoft ?? this.warnSoft,
    danger: danger ?? this.danger,
    dangerSoft: dangerSoft ?? this.dangerSoft,
    shadow: shadow ?? this.shadow,
  );

  @override
  CockpitPalette lerp(ThemeExtension<CockpitPalette>? other, double t) {
    if (other is! CockpitPalette) return this;
    return CockpitPalette(
      canvas: Color.lerp(canvas, other.canvas, t)!,
      card: Color.lerp(card, other.card, t)!,
      cardSubtle: Color.lerp(cardSubtle, other.cardSubtle, t)!,
      border: Color.lerp(border, other.border, t)!,
      borderStrong: Color.lerp(borderStrong, other.borderStrong, t)!,
      ink: Color.lerp(ink, other.ink, t)!,
      muted: Color.lerp(muted, other.muted, t)!,
      teal: Color.lerp(teal, other.teal, t)!,
      indigo: Color.lerp(indigo, other.indigo, t)!,
      ok: Color.lerp(ok, other.ok, t)!,
      okSoft: Color.lerp(okSoft, other.okSoft, t)!,
      warn: Color.lerp(warn, other.warn, t)!,
      warnSoft: Color.lerp(warnSoft, other.warnSoft, t)!,
      danger: Color.lerp(danger, other.danger, t)!,
      dangerSoft: Color.lerp(dangerSoft, other.dangerSoft, t)!,
      shadow: Color.lerp(shadow, other.shadow, t)!,
    );
  }
}

ThemeData ackTierTheme(Brightness brightness, {TargetPlatform? platform}) {
  final resolvedPlatform = platform ?? defaultTargetPlatform;
  final dark = brightness == Brightness.dark;
  final desktop =
      resolvedPlatform == TargetPlatform.macOS ||
      resolvedPlatform == TargetPlatform.windows ||
      resolvedPlatform == TargetPlatform.linux;
  final p = dark ? CockpitPalette.dark : CockpitPalette.light;
  const radius = 14.0;
  const fieldRadius = 9.0;

  final colors = ColorScheme(
    brightness: brightness,
    primary: p.teal,
    onPrimary: dark ? const Color(0xFF04221F) : Colors.white,
    primaryContainer: dark ? const Color(0xFF123632) : const Color(0xFFE3F5F2),
    onPrimaryContainer: dark
        ? const Color(0xFF9EF3E6)
        : const Color(0xFF0B4F4A),
    secondary: p.indigo,
    onSecondary: Colors.white,
    secondaryContainer: dark
        ? const Color(0xFF1A2945)
        : const Color(0xFFE8EFFC),
    onSecondaryContainer: dark
        ? const Color(0xFFC6DBFF)
        : const Color(0xFF233B78),
    tertiary: p.ok,
    onTertiary: Colors.white,
    tertiaryContainer: p.okSoft,
    onTertiaryContainer: p.ok,
    error: p.danger,
    onError: Colors.white,
    errorContainer: p.dangerSoft,
    onErrorContainer: dark ? const Color(0xFFFFC7C7) : const Color(0xFF8C1D1D),
    surface: p.card,
    onSurface: p.ink,
    surfaceDim: p.canvas,
    surfaceBright: p.card,
    surfaceContainerLowest: p.canvas,
    surfaceContainerLow: p.cardSubtle,
    surfaceContainer: dark ? const Color(0xFF1B2935) : const Color(0xFFE9F0F7),
    surfaceContainerHigh: dark
        ? const Color(0xFF223342)
        : const Color(0xFFDFE9F3),
    surfaceContainerHighest: dark
        ? const Color(0xFF293D4E)
        : const Color(0xFFD5E2EE),
    onSurfaceVariant: p.muted,
    outline: p.borderStrong,
    outlineVariant: p.border,
    shadow: p.shadow,
    scrim: Colors.black54,
    inverseSurface: dark ? const Color(0xFFE7EFF6) : const Color(0xFF111C24),
    onInverseSurface: dark ? const Color(0xFF0F1D28) : const Color(0xFFF2F7FB),
    inversePrimary: dark ? const Color(0xFF0F766E) : const Color(0xFF2DD4BF),
  );

  final base = ThemeData(
    useMaterial3: true,
    platform: resolvedPlatform,
    colorScheme: colors,
    scaffoldBackgroundColor: p.canvas,
    canvasColor: p.canvas,
    extensions: [p],
  );

  final text = base.textTheme
      .copyWith(
        headlineLarge: TextStyle(
          fontSize: desktop ? 20 : 24,
          fontWeight: FontWeight.w700,
          letterSpacing: -0.35,
          height: 1.2,
          color: p.ink,
        ),
        headlineSmall: TextStyle(
          fontSize: desktop ? 18 : 20,
          fontWeight: FontWeight.w700,
          letterSpacing: -0.25,
          height: 1.25,
          color: p.ink,
        ),
        titleLarge: TextStyle(
          fontSize: desktop ? 15.5 : 17,
          fontWeight: FontWeight.w700,
          letterSpacing: -0.15,
          height: 1.25,
          color: p.ink,
        ),
        titleMedium: TextStyle(
          fontSize: desktop ? 14.5 : 15.5,
          fontWeight: FontWeight.w600,
          height: 1.3,
          color: p.ink,
        ),
        titleSmall: TextStyle(
          fontSize: desktop ? 13.5 : 14,
          fontWeight: FontWeight.w600,
          height: 1.3,
          color: p.ink,
        ),
        bodyLarge: TextStyle(fontSize: 14.5, height: 1.45, color: p.ink),
        bodyMedium: TextStyle(
          fontSize: desktop ? 13.5 : 14,
          height: 1.45,
          color: p.ink,
        ),
        bodySmall: TextStyle(fontSize: 12.5, height: 1.38, color: p.muted),
        labelLarge: TextStyle(
          fontSize: 13.5,
          fontWeight: FontWeight.w600,
          color: p.ink,
        ),
        labelMedium: TextStyle(
          fontSize: 12,
          fontWeight: FontWeight.w600,
          color: p.muted,
        ),
      )
      .apply(bodyColor: p.ink, displayColor: p.ink);

  final inputBorder = OutlineInputBorder(
    borderRadius: BorderRadius.circular(fieldRadius),
    borderSide: BorderSide(color: p.borderStrong),
  );
  final buttonMetrics = ButtonStyle(
    minimumSize: WidgetStatePropertyAll(Size(0, desktop ? 34 : 40)),
    padding: WidgetStatePropertyAll(
      EdgeInsets.symmetric(horizontal: desktop ? 14 : 16, vertical: 6),
    ),
    textStyle: WidgetStatePropertyAll(text.labelLarge),
    iconSize: const WidgetStatePropertyAll(16),
    visualDensity: VisualDensity.standard,
    tapTargetSize: desktop
        ? MaterialTapTargetSize.shrinkWrap
        : MaterialTapTargetSize.padded,
    shape: const WidgetStatePropertyAll(StadiumBorder()),
  );

  return base.copyWith(
    textTheme: text,
    dividerColor: p.border,
    appBarTheme: AppBarTheme(
      backgroundColor: p.card,
      foregroundColor: p.ink,
      surfaceTintColor: Colors.transparent,
      scrolledUnderElevation: 0,
      elevation: 0,
      centerTitle: false,
      titleTextStyle: text.titleLarge,
      shape: Border(bottom: BorderSide(color: p.border)),
    ),
    cardTheme: CardThemeData(
      color: p.card,
      elevation: 0,
      shadowColor: p.shadow,
      surfaceTintColor: Colors.transparent,
      margin: EdgeInsets.zero,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(radius),
        side: BorderSide(color: p.border),
      ),
    ),
    dialogTheme: DialogThemeData(
      backgroundColor: p.card,
      surfaceTintColor: Colors.transparent,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(18),
        side: BorderSide(color: p.border),
      ),
    ),
    dividerTheme: DividerThemeData(color: p.border, thickness: 1, space: 1),
    switchTheme: SwitchThemeData(
      materialTapTargetSize: MaterialTapTargetSize.shrinkWrap,
      splashRadius: 14,
      trackOutlineColor: const WidgetStatePropertyAll(Colors.transparent),
      trackOutlineWidth: const WidgetStatePropertyAll(0),
      thumbIcon: const WidgetStatePropertyAll(null),
      thumbColor: WidgetStateProperty.resolveWith(
        (states) => states.contains(WidgetState.disabled)
            ? Colors.white70
            : Colors.white,
      ),
      trackColor: WidgetStateProperty.resolveWith((states) {
        final disabled = states.contains(WidgetState.disabled);
        if (states.contains(WidgetState.selected)) {
          return p.teal.withValues(alpha: disabled ? .42 : 1.0);
        }
        final baseTrack = dark
            ? const Color(0xFF263749)
            : const Color(0xFFCBD5E1);
        return baseTrack.withValues(alpha: disabled ? .45 : 1.0);
      }),
    ),
    inputDecorationTheme: InputDecorationTheme(
      filled: true,
      fillColor: dark ? p.cardSubtle : p.card,
      isDense: desktop,
      contentPadding: EdgeInsets.symmetric(
        horizontal: 12,
        vertical: desktop ? 10 : 12,
      ),
      border: inputBorder,
      enabledBorder: inputBorder,
      focusedBorder: inputBorder.copyWith(
        borderSide: BorderSide(color: p.teal, width: 1.6),
      ),
      errorBorder: inputBorder.copyWith(
        borderSide: BorderSide(color: p.danger, width: 1.4),
      ),
      focusedErrorBorder: inputBorder.copyWith(
        borderSide: BorderSide(color: p.danger, width: 1.6),
      ),
      floatingLabelBehavior: FloatingLabelBehavior.auto,
    ),
    filledButtonTheme: FilledButtonThemeData(
      style: FilledButton.styleFrom(
        backgroundColor: p.teal,
        foregroundColor: colors.onPrimary,
        elevation: 0,
      ).merge(buttonMetrics),
    ),
    outlinedButtonTheme: OutlinedButtonThemeData(
      style: OutlinedButton.styleFrom(
        foregroundColor: p.ink,
        backgroundColor: p.card,
        side: BorderSide(color: p.borderStrong),
      ).merge(buttonMetrics),
    ),
    textButtonTheme: TextButtonThemeData(
      style: TextButton.styleFrom(foregroundColor: p.teal).merge(buttonMetrics),
    ),
    segmentedButtonTheme: SegmentedButtonThemeData(
      style: ButtonStyle(
        shape: WidgetStatePropertyAll(
          RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
        ),
        side: WidgetStatePropertyAll(BorderSide(color: p.borderStrong)),
        backgroundColor: WidgetStateProperty.resolveWith(
          (states) => states.contains(WidgetState.selected)
              ? colors.primaryContainer
              : p.card,
        ),
        foregroundColor: WidgetStateProperty.resolveWith(
          (states) => states.contains(WidgetState.selected)
              ? colors.onPrimaryContainer
              : p.muted,
        ),
      ),
    ),
    chipTheme: ChipThemeData(
      backgroundColor: p.cardSubtle,
      selectedColor: colors.primaryContainer,
      side: BorderSide(color: p.border),
      shape: const StadiumBorder(),
      labelStyle: text.labelMedium?.copyWith(color: p.ink),
    ),
    tabBarTheme: TabBarThemeData(
      dividerColor: p.border,
      indicatorColor: p.teal,
      indicator: UnderlineTabIndicator(
        borderSide: BorderSide(color: p.teal, width: 2.5),
      ),
      labelColor: p.ink,
      unselectedLabelColor: p.muted,
      labelStyle: text.labelLarge?.copyWith(fontWeight: FontWeight.w700),
      unselectedLabelStyle: text.labelLarge?.copyWith(
        fontWeight: FontWeight.w500,
      ),
    ),
    navigationBarTheme: NavigationBarThemeData(
      backgroundColor: p.card,
      surfaceTintColor: Colors.transparent,
      elevation: 0,
      height: 64,
      indicatorColor: colors.primaryContainer,
      labelTextStyle: WidgetStateProperty.resolveWith(
        (states) => text.labelMedium?.copyWith(
          color: states.contains(WidgetState.selected) ? p.teal : p.muted,
          fontWeight: states.contains(WidgetState.selected)
              ? FontWeight.w700
              : FontWeight.w500,
        ),
      ),
      iconTheme: WidgetStateProperty.resolveWith(
        (states) => IconThemeData(
          size: 21,
          color: states.contains(WidgetState.selected) ? p.teal : p.muted,
        ),
      ),
    ),
    snackBarTheme: SnackBarThemeData(
      behavior: SnackBarBehavior.floating,
      backgroundColor: dark ? const Color(0xFF1F303E) : const Color(0xFF13222E),
      contentTextStyle: text.bodyMedium?.copyWith(color: Colors.white),
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
    ),
  );
}

ButtonStyle compactCockpitButtonStyle(
  BuildContext context, {
  bool iconOnly = false,
}) => ButtonStyle(
  minimumSize: WidgetStatePropertyAll(Size(iconOnly ? 32 : 0, 32)),
  padding: WidgetStatePropertyAll(
    iconOnly
        ? EdgeInsets.zero
        : const EdgeInsets.symmetric(horizontal: 11, vertical: 6),
  ),
  textStyle: WidgetStatePropertyAll(Theme.of(context).textTheme.labelMedium),
  iconSize: const WidgetStatePropertyAll(15),
  visualDensity: VisualDensity.standard,
  tapTargetSize: Theme.of(context).filledButtonTheme.style?.tapTargetSize,
);

class CockpitActionButton extends StatelessWidget {
  const CockpitActionButton({
    super.key,
    required this.label,
    required this.onPressed,
    this.icon,
    this.compact = false,
  });

  final String label;
  final VoidCallback? onPressed;
  final IconData? icon;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final gradientStyle =
        FilledButton.styleFrom(
          backgroundColor: Colors.transparent,
          disabledBackgroundColor: Colors.transparent,
          foregroundColor: Colors.white,
          disabledForegroundColor: Colors.white70,
        ).copyWith(
          backgroundBuilder: (_, states, child) {
            final alpha = states.contains(WidgetState.disabled) ? .42 : 1.0;
            return Ink(
              decoration: ShapeDecoration(
                shape: const StadiumBorder(),
                gradient: LinearGradient(
                  colors: [
                    p.teal.withValues(alpha: alpha),
                    Color.lerp(p.teal, p.indigo, .55)!.withValues(alpha: alpha),
                  ],
                  begin: Alignment.topLeft,
                  end: Alignment.bottomRight,
                ),
              ),
              child: child,
            );
          },
        );
    final style = compact
        ? gradientStyle.merge(compactCockpitButtonStyle(context))
        : gradientStyle;
    final text = Text(label, maxLines: 1, overflow: TextOverflow.ellipsis);
    return icon == null
        ? FilledButton(onPressed: onPressed, style: style, child: text)
        : FilledButton.icon(
            onPressed: onPressed,
            style: style,
            icon: Icon(icon),
            label: text,
          );
  }
}
