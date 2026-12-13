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

  bool get isDark => canvas.computeLuminance() < 0.2;

  Color get sidebar =>
      isDark ? const Color(0xFF111214) : const Color(0xFFF4EEDB);
  Color get sidebarHover =>
      isDark ? const Color(0xFF202123) : const Color(0xFFF2ECD9);
  Color get sidebarActive =>
      isDark ? const Color(0xFF422F23) : const Color(0xFFFBE7B9);
  Color get sidebarActiveBorder =>
      isDark ? const Color(0xFF56616C) : const Color(0xFFE7C995);
  Color get sidebarText =>
      isDark ? const Color(0xFFDDDDDF) : const Color(0xFF4B4033);
  Color get elevated =>
      isDark ? const Color(0xFF202123) : const Color(0xFFFFFEFB);
  Color get line => isDark ? const Color(0x0EFFFFFF) : const Color(0xFFECE4D6);
  Color get sidebarDivider => isDark ? line : border;
  Color get secondaryText =>
      isDark ? const Color(0xFFCECED1) : const Color(0xFF4B4033);
  Color get disabledText =>
      isDark ? const Color(0xFF6D6E73) : const Color(0xFF9E8C76);
  Color get buttonFill =>
      isDark ? const Color(0xFF242527) : const Color(0xFFF2ECD9);
  Color get buttonHover =>
      isDark ? const Color(0xFF303134) : const Color(0xFFF1E1CE);
  Color get buttonPrimary =>
      isDark ? const Color(0xFFFF913F) : const Color(0xFFE9A46D);
  Color get buttonPrimaryHover =>
      isDark ? const Color(0xFFFFA45E) : const Color(0xFFE29A5F);
  Color get buttonPrimaryPressed =>
      isDark ? const Color(0xFFED7B2B) : const Color(0xFFDC9257);
  Color get buttonText =>
      isDark ? const Color(0xFF24170D) : const Color(0xFF211E18);
  Color get accentBorder =>
      isDark ? const Color(0x61FF8C38) : const Color(0x4D995120);
  Color get accentWash =>
      isDark ? const Color(0x24FF8C38) : const Color(0xFFFBE5AC);
  double get radiusCard => isDark ? 16 : 14;
  double get radiusField => isDark ? 14 : 10;
  double get radiusButton => isDark ? 999 : 10;

  // Defaults keep the standalone console's dark log viewport in either theme.
  Color get logBackground => const Color(0xFF0E171F);
  Color get logEmpty => const Color(0xFF8CA2B5);
  Color get logTimestamp => const Color(0xFF6E8599);
  Color get logTag => const Color(0xFF60A5FA);
  Color get logMessage => const Color(0xFFE2ECF5);
  Color get logInfo => const Color(0xFF34D399);
  Color get logWarning => const Color(0xFFFBBF24);
  Color get logError => const Color(0xFFF87171);
  Color get selection =>
      isDark ? const Color(0xFFFF8C38) : const Color(0xFFCB861C);
  Color get switchTrack =>
      isDark ? const Color(0xFF303134) : const Color(0xFFDED0B6);

  static const light = CockpitPalette(
    canvas: Color(0xFFF7F1E4),
    card: Color(0xFFFFFEFB),
    cardSubtle: Color(0xFFF2ECD9),
    border: Color(0xFFDED0B6),
    borderStrong: Color(0xFFCEBCA0),
    ink: Color(0xFF211E18),
    muted: Color(0xFF6A5845),
    teal: Color(0xFF8C602F),
    indigo: Color(0xFF4584BB),
    ok: Color(0xFF346337),
    okSoft: Color(0xFFE7F1DE),
    warn: Color(0xFF834515),
    warnSoft: Color(0xFFFBE5AC),
    danger: Color(0xFFA13431),
    dangerSoft: Color(0xFFFAE4DF),
    shadow: Color(0x0F633B1B),
  );

  static const dark = CockpitPalette(
    canvas: Color(0xFF101113),
    card: Color(0xFF191A1C),
    cardSubtle: Color(0xFF232426),
    border: Color(0x17FFFFFF),
    borderStrong: Color(0x26FFFFFF),
    ink: Color(0xFFF5F5F6),
    muted: Color(0xFF9B9CA1),
    teal: Color(0xFFFF8C38),
    indigo: Color(0xFF55ADFF),
    ok: Color(0xFFA1E88D),
    okSoft: Color(0x1F80D666),
    warn: Color(0xFFFFC05A),
    warnSoft: Color(0xFF483422),
    danger: Color(0xFFFF858C),
    dangerSoft: Color(0xFF482A30),
    shadow: Color(0x2E000000),
  );

  static CockpitPalette of(BuildContext context) {
    final theme = Theme.of(context);
    final ext = theme.extension<CockpitPalette>();
    if (ext != null) return ext;
    return theme.brightness == Brightness.dark ? dark : light;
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

ButtonStyle _ackwrapButton(
  CockpitPalette p, {
  required bool primary,
  required bool ghost,
  required double height,
  required double horizontalPadding,
  required double fontSize,
  required bool desktop,
}) {
  final bg = primary
      ? p.buttonPrimary
      : ghost
      ? Colors.transparent
      : p.buttonFill;
  final hoverBg = primary
      ? p.buttonPrimaryHover
      : ghost
      ? p.sidebarHover
      : p.buttonHover;
  final fg = primary
      ? p.buttonText
      : ghost
      ? p.secondaryText
      : p.ink;
  final outlined = !primary && !ghost;
  return ButtonStyle(
    minimumSize: WidgetStatePropertyAll(Size(0, height)),
    maximumSize: WidgetStatePropertyAll(Size(double.infinity, height)),
    padding: WidgetStatePropertyAll(
      EdgeInsets.symmetric(horizontal: horizontalPadding, vertical: 0),
    ),
    textStyle: WidgetStatePropertyAll(
      TextStyle(
        fontSize: fontSize,
        height: 1.35,
        fontWeight: primary ? FontWeight.w600 : FontWeight.w500,
      ),
    ),
    iconSize: const WidgetStatePropertyAll(15),
    shape: WidgetStatePropertyAll(
      RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(p.radiusButton),
      ),
    ),
    foregroundColor: WidgetStateProperty.resolveWith((states) {
      if (states.contains(WidgetState.disabled)) {
        return p.isDark
            ? fg.withValues(alpha: .48)
            : const Color(0xFF9CA3AF);
      }
      return fg;
    }),
    backgroundColor: WidgetStateProperty.resolveWith((states) {
      if (states.contains(WidgetState.disabled)) {
        return p.isDark || ghost
            ? bg.withValues(alpha: bg.a * .48)
            : const Color(0xFFE5E7EB);
      }
      if (states.contains(WidgetState.pressed) && primary) {
        return p.buttonPrimaryPressed;
      }
      return states.contains(WidgetState.hovered) ? hoverBg : bg;
    }),
    side: WidgetStateProperty.resolveWith((states) {
      if (states.contains(WidgetState.disabled)) {
        return !p.isDark && !ghost
            ? const BorderSide(color: Color(0xFFD1D5DB))
            : BorderSide(color: outlined ? p.line : Colors.transparent);
      }
      if (states.contains(WidgetState.focused)) {
        return BorderSide(color: p.teal, width: 1.5);
      }
      if (outlined && states.contains(WidgetState.hovered)) {
        return BorderSide(color: p.accentBorder);
      }
      return BorderSide(
        color: outlined && p.isDark ? p.border : Colors.transparent,
      );
    }),
    overlayColor: const WidgetStatePropertyAll(Colors.transparent),
    splashFactory: NoSplash.splashFactory,
    elevation: const WidgetStatePropertyAll(0),
    tapTargetSize: desktop
        ? MaterialTapTargetSize.shrinkWrap
        : MaterialTapTargetSize.padded,
    visualDensity: VisualDensity.standard,
    animationDuration: const Duration(milliseconds: 150),
  );
}

/// Hosts may supply the palette used by both the components and Material.
ThemeData ackTierTheme(
  Brightness brightness, {
  TargetPlatform? platform,
  CockpitPalette? palette,
}) {
  final resolvedPlatform = platform ?? defaultTargetPlatform;
  final dark = brightness == Brightness.dark;
  final desktop =
      resolvedPlatform == TargetPlatform.macOS ||
      resolvedPlatform == TargetPlatform.windows ||
      resolvedPlatform == TargetPlatform.linux;
  final p = palette ?? (dark ? CockpitPalette.dark : CockpitPalette.light);
  final windows = resolvedPlatform == TargetPlatform.windows;
  final font = windows ? 'Segoe UI' : null;
  final fontFallback = windows
      ? const ['Microsoft YaHei', 'Segoe UI Emoji', 'Segoe UI Symbol']
      : null;

  final colors = ColorScheme(
    brightness: brightness,
    primary: p.teal,
    onPrimary: p.buttonText,
    primaryContainer: Color.alphaBlend(p.accentWash, p.cardSubtle),
    onPrimaryContainer:
        palette?.teal ??
        (dark ? const Color(0xFFFFA45E) : const Color(0xFF654426)),
    secondary: p.indigo,
    onSecondary: Colors.white,
    secondaryContainer: dark
        ? const Color(0xFF1D2835)
        : const Color(0xFFE5EEF8),
    onSecondaryContainer: p.indigo,
    tertiary: p.ok,
    onTertiary: p.buttonText,
    tertiaryContainer: p.okSoft,
    onTertiaryContainer: p.ok,
    error: p.danger,
    onError: dark ? const Color(0xFF281215) : Colors.white,
    errorContainer: p.dangerSoft,
    onErrorContainer: p.danger,
    surface: p.card,
    onSurface: p.ink,
    surfaceDim: p.canvas,
    surfaceBright: p.card,
    surfaceContainerLowest: p.canvas,
    surfaceContainerLow: p.sidebar,
    surfaceContainer: p.cardSubtle,
    surfaceContainerHigh: p.buttonFill,
    surfaceContainerHighest: p.buttonHover,
    onSurfaceVariant: p.secondaryText,
    outline: p.muted,
    outlineVariant: p.border,
    shadow: p.shadow,
    scrim: dark ? const Color(0xAD000000) : const Color(0x3D483122),
    inverseSurface: dark ? const Color(0xFFF5F5F6) : const Color(0xFF191A1C),
    onInverseSurface: dark ? const Color(0xFF101113) : const Color(0xFFF7F1E4),
    inversePrimary: dark ? const Color(0xFF8C602F) : const Color(0xFFFF8C38),
  );

  final base = ThemeData(
    useMaterial3: true,
    platform: resolvedPlatform,
    colorScheme: colors,
    scaffoldBackgroundColor: p.canvas,
    canvasColor: p.canvas,
    fontFamily: font,
    fontFamilyFallback: fontFallback,
    extensions: [p],
  );

  final text = base.textTheme
      .copyWith(
        headlineLarge: TextStyle(
          fontSize: desktop ? 22 : 24,
          fontWeight: FontWeight.w700,
          letterSpacing: -0.45,
          height: 1.25,
          color: p.ink,
        ),
        headlineSmall: TextStyle(
          fontSize: desktop ? 20 : 22,
          fontWeight: FontWeight.w700,
          letterSpacing: -0.35,
          height: 1.25,
          color: p.ink,
        ),
        titleLarge: TextStyle(
          fontSize: desktop ? 16 : 17,
          fontWeight: FontWeight.w600,
          letterSpacing: -0.15,
          height: 1.35,
          color: p.ink,
        ),
        titleMedium: TextStyle(
          fontSize: desktop ? 14 : 15,
          fontWeight: FontWeight.w600,
          height: 1.38,
          color: p.ink,
        ),
        titleSmall: TextStyle(
          fontSize: desktop ? 13 : 14,
          fontWeight: FontWeight.w600,
          height: 1.4,
          color: p.ink,
        ),
        bodyLarge: TextStyle(fontSize: desktop ? 13 : 14, height: 1.45, color: p.ink),
        bodyMedium: TextStyle(
          fontSize: desktop ? 13 : 14,
          height: 1.45,
          color: p.ink,
        ),
        bodySmall: TextStyle(fontSize: 12, height: 1.42, color: p.muted),
        labelLarge: TextStyle(
          fontSize: 13,
          fontWeight: FontWeight.w500,
          color: p.ink,
        ),
        labelMedium: TextStyle(
          fontSize: 12,
          fontWeight: FontWeight.w500,
          color: p.muted,
        ),
        labelSmall: TextStyle(
          fontSize: 11,
          fontWeight: FontWeight.w500,
          color: p.muted,
        ),
      )
      .apply(
        bodyColor: p.ink,
        displayColor: p.ink,
        fontFamily: font,
        fontFamilyFallback: fontFallback,
      );

  final inputBorder = OutlineInputBorder(
    borderRadius: BorderRadius.circular(p.radiusField),
    borderSide: BorderSide(color: p.border),
  );

  return base.copyWith(
    textTheme: text,
    dividerColor: p.line,
    appBarTheme: AppBarTheme(
      backgroundColor: p.canvas,
      foregroundColor: p.ink,
      surfaceTintColor: Colors.transparent,
      scrolledUnderElevation: 0,
      elevation: 0,
      centerTitle: false,
      titleTextStyle: text.titleLarge,
      shape: Border(bottom: BorderSide(color: p.line)),
    ),
    cardTheme: CardThemeData(
      color: p.card,
      elevation: 2,
      shadowColor: dark ? const Color(0x4D000000) : const Color(0x406D532F),
      surfaceTintColor: Colors.transparent,
      margin: EdgeInsets.zero,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(p.radiusCard),
        side: BorderSide(color: dark ? p.border : p.borderStrong),
      ),
    ),
    dialogTheme: DialogThemeData(
      backgroundColor: p.elevated,
      barrierColor: colors.scrim,
      surfaceTintColor: Colors.transparent,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(dark ? 24 : 14),
        side: BorderSide(color: p.border),
      ),
    ),
    dividerTheme: DividerThemeData(color: p.line, thickness: 1, space: 1),
    checkboxTheme: CheckboxThemeData(
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(3)),
      side: WidgetStateBorderSide.resolveWith(
        (states) => BorderSide(
          color: states.contains(WidgetState.focused) ? p.teal : p.muted,
        ),
      ),
      fillColor: WidgetStateProperty.resolveWith((states) {
        if (states.contains(WidgetState.disabled)) return p.buttonHover;
        return states.contains(WidgetState.selected)
            ? p.selection
            : p.buttonFill;
      }),
      checkColor: WidgetStatePropertyAll(p.buttonText),
      materialTapTargetSize: desktop
          ? MaterialTapTargetSize.shrinkWrap
          : MaterialTapTargetSize.padded,
    ),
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
          return p.selection.withValues(alpha: disabled ? .42 : 1.0);
        }
        return disabled
            ? p.switchTrack.withValues(alpha: p.switchTrack.a * .45)
            : p.switchTrack;
      }),
    ),
    inputDecorationTheme: InputDecorationTheme(
      filled: true,
      fillColor: p.buttonFill,
      hoverColor: Colors.transparent,
      isDense: desktop,
      constraints: BoxConstraints(minHeight: desktop ? 34 : 42),
      contentPadding: EdgeInsets.symmetric(
        horizontal: 12,
        vertical: desktop ? 12.5 : 12,
      ),
      border: inputBorder,
      enabledBorder: inputBorder,
      disabledBorder: inputBorder,
      focusedBorder: inputBorder.copyWith(
        borderSide: BorderSide(color: p.teal, width: 1.2),
      ),
      errorBorder: inputBorder.copyWith(
        borderSide: BorderSide(color: p.danger, width: 1.2),
      ),
      focusedErrorBorder: inputBorder.copyWith(
        borderSide: BorderSide(color: p.danger, width: 1.5),
      ),
      floatingLabelBehavior: FloatingLabelBehavior.auto,
    ),
    filledButtonTheme: FilledButtonThemeData(
      style: _ackwrapButton(
        p,
        primary: true,
        ghost: false,
        height: desktop ? 34 : 40,
        horizontalPadding: desktop ? 14 : 16,
        fontSize: 13,
        desktop: desktop,
      ),
    ),
    outlinedButtonTheme: OutlinedButtonThemeData(
      style: _ackwrapButton(
        p,
        primary: false,
        ghost: false,
        height: desktop ? 34 : 40,
        horizontalPadding: desktop ? 14 : 16,
        fontSize: 13,
        desktop: desktop,
      ),
    ),
    textButtonTheme: TextButtonThemeData(
      style: _ackwrapButton(
        p,
        primary: false,
        ghost: true,
        height: desktop ? 34 : 40,
        horizontalPadding: desktop ? 12 : 14,
        fontSize: 13,
        desktop: desktop,
      ),
    ),
    iconButtonTheme: IconButtonThemeData(
      style: _ackwrapButton(
        p,
        primary: false,
        ghost: true,
        height: 32,
        horizontalPadding: 6,
        fontSize: 13,
        desktop: desktop,
      ).copyWith(
        minimumSize: const WidgetStatePropertyAll(Size.square(32)),
        padding: const WidgetStatePropertyAll(EdgeInsets.all(6)),
        iconSize: const WidgetStatePropertyAll(16),
      ),
    ),
    popupMenuTheme: PopupMenuThemeData(
      color: p.elevated,
      surfaceTintColor: Colors.transparent,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(p.radiusField),
        side: BorderSide(color: p.border),
      ),
      textStyle: text.bodyMedium?.copyWith(color: p.ink),
    ),
    scrollbarTheme: ScrollbarThemeData(
      radius: const Radius.circular(999),
      thickness: const WidgetStatePropertyAll(6),
      thumbColor: WidgetStateProperty.resolveWith(
        (states) => states.contains(WidgetState.hovered) ? p.muted : p.border,
      ),
    ),
    textSelectionTheme: TextSelectionThemeData(
      cursorColor: p.teal,
      selectionColor: p.teal.withValues(alpha: .32),
    ),
    segmentedButtonTheme: SegmentedButtonThemeData(
      style: ButtonStyle(
        shape: WidgetStatePropertyAll(
          RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
        ),
        side: WidgetStatePropertyAll(BorderSide(color: p.border)),
        backgroundColor: WidgetStateProperty.resolveWith(
          (states) => states.contains(WidgetState.selected)
              ? colors.primaryContainer
              : p.buttonFill,
        ),
        foregroundColor: WidgetStateProperty.resolveWith(
          (states) => states.contains(WidgetState.selected) ? p.ink : p.muted,
        ),
        overlayColor: const WidgetStatePropertyAll(Colors.transparent),
        splashFactory: NoSplash.splashFactory,
      ),
    ),
    chipTheme: ChipThemeData(
      backgroundColor: p.buttonFill,
      selectedColor: colors.primaryContainer,
      side: BorderSide(color: p.border),
      shape: const StadiumBorder(),
      labelStyle: text.labelMedium?.copyWith(color: p.ink),
    ),
    tabBarTheme: TabBarThemeData(
      dividerColor: p.line,
      indicatorColor: p.teal,
      indicator: UnderlineTabIndicator(
        borderSide: BorderSide(color: p.teal, width: 2.5),
      ),
      labelColor: p.ink,
      unselectedLabelColor: p.muted,
      labelStyle: text.labelLarge?.copyWith(fontWeight: FontWeight.w600),
      unselectedLabelStyle: text.labelLarge?.copyWith(
        fontWeight: FontWeight.w500,
      ),
    ),
    navigationBarTheme: NavigationBarThemeData(
      backgroundColor: p.sidebar,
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
      backgroundColor: p.elevated,
      contentTextStyle: text.bodyMedium?.copyWith(color: p.ink),
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(12),
        side: BorderSide(color: p.border),
      ),
    ),
  );
}

ButtonStyle compactCockpitButtonStyle(
  BuildContext context, {
  bool iconOnly = false,
}) {
  final p = CockpitPalette.of(context);
  return ButtonStyle(
    minimumSize: WidgetStatePropertyAll(Size(iconOnly ? 32 : 0, 32)),
    maximumSize: const WidgetStatePropertyAll(Size(double.infinity, 32)),
    padding: WidgetStatePropertyAll(
      iconOnly
          ? EdgeInsets.zero
          : const EdgeInsets.symmetric(horizontal: 12, vertical: 0),
    ),
    textStyle: WidgetStatePropertyAll(
      Theme.of(context).textTheme.labelMedium?.copyWith(
        fontSize: 12.5,
        height: 1.35,
        fontWeight: FontWeight.w500,
      ),
    ),
    iconSize: const WidgetStatePropertyAll(15),
    shape: WidgetStatePropertyAll(
      RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(p.radiusButton),
      ),
    ),
    overlayColor: const WidgetStatePropertyAll(Colors.transparent),
    splashFactory: NoSplash.splashFactory,
    visualDensity: VisualDensity.standard,
    tapTargetSize: Theme.of(context).filledButtonTheme.style?.tapTargetSize,
    animationDuration: const Duration(milliseconds: 150),
  );
}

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
    final desktop = isDesktopConsole(context);
    final style = _ackwrapButton(
      p,
      primary: true,
      ghost: false,
      height: compact ? 32 : (desktop ? 34 : 40),
      horizontalPadding: compact ? 13 : (desktop ? 15 : 18),
      fontSize: compact ? 12.5 : 13,
      desktop: desktop,
    );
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
