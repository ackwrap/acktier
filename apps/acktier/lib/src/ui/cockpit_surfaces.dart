import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import 'cockpit_widgets.dart';
import 'country_flags.dart';
import 'theme.dart';

/// Decorate embedded workbench cards without replacing their Material,
/// shape, clipping, ink effects or semantics.
class CockpitCardSurface extends InheritedWidget {
  const CockpitCardSurface({
    super.key,
    required this.builder,
    required super.child,
  });

  final Widget Function(BuildContext, Widget)? builder;

  @override
  bool updateShouldNotify(CockpitCardSurface oldWidget) =>
      builder != oldWidget.builder;

  static Widget card(
    BuildContext context, {
    Key? key,
    ShapeBorder? shape,
    Clip? clipBehavior,
    required Widget child,
  }) {
    final builder = context
        .dependOnInheritedWidgetOfExactType<CockpitCardSurface>()
        ?.builder;
    final card = Card(
      key: key,
      shape:
          shape ??
          (builder == null
              ? null
              : RoundedRectangleBorder(
                  borderRadius: BorderRadius.circular(
                    CockpitPalette.of(context).radiusCard,
                  ),
                )),
      clipBehavior: clipBehavior,
      color: builder == null ? null : Colors.transparent,
      elevation: builder == null ? null : 0,
      surfaceTintColor: builder == null ? null : Colors.transparent,
      child: child,
    );
    return builder?.call(context, card) ?? card;
  }
}

/// Card section wrapper with an optional header and tinted footer strip.
class CockpitSectionCard extends StatelessWidget {
  const CockpitSectionCard({
    super.key,
    this.cardKey,
    this.title,
    this.subtitle,
    this.icon,
    this.trailing,
    required this.children,
    this.footer,
    this.padding,
    this.spacing = 12,
    this.shape,
  });

  final Key? cardKey;
  final String? title;
  final String? subtitle;
  final IconData? icon;
  final Widget? trailing;
  final List<Widget> children;
  final Widget? footer;
  final EdgeInsetsGeometry? padding;
  final double spacing;
  final ShapeBorder? shape;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    return CockpitCardSurface.card(
      context,
      key: cardKey,
      shape: shape,
      clipBehavior: Clip.antiAlias,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        mainAxisSize: MainAxisSize.min,
        children: [
          Padding(
            padding: padding ?? const EdgeInsets.all(18),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: spacing,
              children: [
                if (title != null)
                  CockpitPanelHeader(
                    icon: icon,
                    title: title!,
                    subtitle: subtitle,
                    trailing: trailing,
                  ),
                ...children,
              ],
            ),
          ),
          if (footer != null) ...[
            const Divider(height: 1),
            ColoredBox(color: p.cardSubtle, child: footer!),
          ],
        ],
      ),
    );
  }
}

/// Subtle inset container for grouped status, helper panels, and controls.
class CockpitInsetBox extends StatelessWidget {
  const CockpitInsetBox({
    super.key,
    required this.child,
    this.tone = PillTone.neutral,
    this.padding = const EdgeInsets.symmetric(horizontal: 13, vertical: 11),
    this.radius = 10,
    this.borderColor,
  });

  final Widget child;
  final PillTone tone;
  final EdgeInsetsGeometry padding;
  final double radius;
  final Color? borderColor;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final colors = Theme.of(context).colorScheme;
    final (bg, defaultBorder) = switch (tone) {
      PillTone.neutral => (p.cardSubtle, p.border),
      PillTone.ok => (p.okSoft, p.ok.withValues(alpha: .32)),
      PillTone.warn => (p.warnSoft, p.warn.withValues(alpha: .32)),
      PillTone.danger => (p.dangerSoft, p.danger.withValues(alpha: .34)),
      PillTone.info => (
        colors.secondaryContainer.withValues(alpha: .55),
        p.indigo.withValues(alpha: .26),
      ),
    };
    return Material(
      color: bg,
      clipBehavior: Clip.antiAlias,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(radius),
        side: BorderSide(color: borderColor ?? defaultBorder),
      ),
      child: Padding(padding: padding, child: child),
    );
  }
}

/// Unified semantic banner for errors, warnings, success confirmations, and hints.
class CockpitNoticeBanner extends StatelessWidget {
  const CockpitNoticeBanner({
    super.key,
    required this.message,
    this.tone = PillTone.info,
    this.icon,
    this.liveRegion = false,
  });

  final String message;
  final PillTone tone;
  final IconData? icon;
  final bool liveRegion;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final fg = switch (tone) {
      PillTone.ok => p.ok,
      PillTone.warn => p.warn,
      PillTone.danger => p.danger,
      PillTone.info => p.indigo,
      PillTone.neutral => p.muted,
    };
    final resolvedIcon =
        icon ??
        switch (tone) {
          PillTone.ok => Icons.check_circle_outline_rounded,
          PillTone.warn => Icons.warning_amber_rounded,
          PillTone.danger => Icons.error_outline_rounded,
          PillTone.info => Icons.info_outline_rounded,
          PillTone.neutral => Icons.info_outline_rounded,
        };
    final content = CockpitInsetBox(
      tone: tone,
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        spacing: 8,
        children: [
          Icon(resolvedIcon, size: 17, color: fg),
          Expanded(
            child: Text(
              message,
              style: Theme.of(context).textTheme.bodySmall?.copyWith(
                fontSize: 13,
                color: fg,
                fontWeight: FontWeight.w500,
              ),
            ),
          ),
        ],
      ),
    );
    if (!liveRegion) return content;
    return Semantics(liveRegion: true, child: content);
  }
}

/// Structured key-value metadata row inside cards or inset boxes.
class CockpitMetaRow extends StatelessWidget {
  const CockpitMetaRow({
    super.key,
    required this.label,
    required this.value,
    this.monospace = false,
    this.copyable = false,
    this.copyValue,
    this.trailing,
    this.divider = false,
  });

  final String label;
  final String value;
  final bool monospace;
  final bool copyable;
  final String? copyValue;
  final Widget? trailing;
  final bool divider;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final theme = Theme.of(context);
    final display = value.trim().isEmpty ? '—' : value;
    final canCopy = copyable && (copyValue ?? value).trim().isNotEmpty;
    final accessory = trailing;
    final valueRow = Row(
      mainAxisAlignment: MainAxisAlignment.end,
      mainAxisSize: MainAxisSize.min,
      spacing: 6,
      children: [
        Flexible(
          child: SelectableText.rich(
            countryFlagText(display),
            textAlign: TextAlign.end,
            style: theme.textTheme.bodySmall?.copyWith(
              color: p.ink,
              fontWeight: FontWeight.w600,
              fontFamily: monospace ? 'monospace' : null,
              fontSize: monospace ? 12 : 12.5,
            ),
          ),
        ),
        if (canCopy)
          IconButton(
            tooltip: tr(context, 'Copy'),
            onPressed: () async {
              await Clipboard.setData(ClipboardData(text: copyValue ?? value));
              if (!context.mounted) return;
              ScaffoldMessenger.of(context)
                  .showSnackBar(SnackBar(content: Text(tr(context, 'Copied'))));
            },
            style: IconButton.styleFrom(
              fixedSize: const Size.square(26),
              minimumSize: Size.zero,
              padding: EdgeInsets.zero,
              tapTargetSize: MaterialTapTargetSize.shrinkWrap,
            ),
            icon: Icon(Icons.copy_rounded, size: 14, color: p.muted),
          ),
      ],
    );
    final row = Row(
      crossAxisAlignment: CrossAxisAlignment.center,
      spacing: 10,
      children: [
        Flexible(
          flex: 2,
          fit: FlexFit.tight,
          child: Text(
            tr(context, label),
            style: theme.textTheme.bodySmall?.copyWith(
              color: p.muted,
              fontWeight: FontWeight.w500,
            ),
          ),
        ),
        Expanded(
          flex: 4,
          child: accessory == null
              ? valueRow
              : Wrap(
                  alignment: WrapAlignment.end,
                  spacing: 6,
                  runSpacing: 6,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [valueRow, accessory],
                ),
        ),
      ],
    );
    if (!divider) return row;
    return DecoratedBox(
      decoration: BoxDecoration(
        border: Border(top: BorderSide(color: p.border)),
      ),
      child: Padding(padding: const EdgeInsets.only(top: 8), child: row),
    );
  }
}

/// Shared segmented pill TabBar strip matching AckTier's workbench cockpit.
class CockpitTabStrip extends StatelessWidget {
  const CockpitTabStrip({
    super.key,
    required this.controller,
    required this.tabs,
  });

  final TabController controller;
  final List<Widget> tabs;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final dark = Theme.of(context).brightness == Brightness.dark;
    const tabRadius = BorderRadius.all(Radius.circular(999));
    return Align(
      alignment: AlignmentDirectional.centerStart,
      child: Material(
        shape: StadiumBorder(side: BorderSide(color: p.border)),
        color: p.cardSubtle,
        clipBehavior: Clip.antiAlias,
        child: Padding(
          padding: const EdgeInsets.all(2),
          child: TabBar(
            controller: controller,
            isScrollable: true,
            tabAlignment: TabAlignment.start,
            dividerColor: Colors.transparent,
            dividerHeight: 0,
            labelColor: dark ? p.ink : p.teal,
            unselectedLabelColor: p.muted,
            labelStyle: Theme.of(context).textTheme.labelMedium
                ?.copyWith(fontWeight: FontWeight.w700, fontSize: 12.5),
            unselectedLabelStyle: Theme.of(context).textTheme.labelMedium
                ?.copyWith(fontWeight: FontWeight.w500, fontSize: 12.5),
            indicatorSize: TabBarIndicatorSize.tab,
            indicator: BoxDecoration(
              color: dark ? p.card : p.card,
              border: Border.all(color: p.teal),
              borderRadius: tabRadius,
            ),
            splashBorderRadius: tabRadius,
            splashFactory: NoSplash.splashFactory,
            overlayColor: WidgetStateProperty.resolveWith((states) {
              if (states.contains(WidgetState.focused)) {
                return p.teal.withValues(alpha: .22);
              }
              if (states.contains(WidgetState.hovered)) {
                return p.ink.withValues(alpha: .06);
              }
              return Colors.transparent;
            }),
            labelPadding: const EdgeInsets.symmetric(horizontal: 13),
            tabs: tabs,
          ),
        ),
      ),
    );
  }
}

/// Consistent wrapping toolbar row for filters, search fields, and actions.
class CockpitToolbar extends StatelessWidget {
  const CockpitToolbar({
    super.key,
    this.leading,
    this.trailing = const [],
    this.spacing = 12,
    this.runSpacing = 8,
  });

  final Widget? leading;
  final List<Widget> trailing;
  final double spacing;
  final double runSpacing;

  @override
  Widget build(BuildContext context) => Wrap(
    alignment: WrapAlignment.spaceBetween,
    crossAxisAlignment: WrapCrossAlignment.center,
    spacing: spacing,
    runSpacing: runSpacing,
    children: [
      ?leading,
      if (trailing.isNotEmpty)
        Wrap(
          spacing: 8,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: trailing,
        ),
    ],
  );
}
