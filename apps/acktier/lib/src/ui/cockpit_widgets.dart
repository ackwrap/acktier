import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import 'cockpit_surfaces.dart' show CockpitCardSurface;
import 'theme.dart';

export 'cockpit_forms.dart';
export 'cockpit_settings_blocks.dart';
export 'cockpit_surfaces.dart';

enum PillTone { neutral, ok, warn, danger, info }

class CockpitStatusPill extends StatelessWidget {
  const CockpitStatusPill({
    super.key,
    required this.label,
    this.tone = PillTone.neutral,
    this.dot = false,
    this.icon,
    this.compact = false,
    this.maxLines = 1,
  });

  final String label;
  final PillTone tone;
  final bool dot;
  final IconData? icon;
  final bool compact;
  final int? maxLines;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final (fg, bg, border) = switch (tone) {
      PillTone.ok => (p.ok, p.okSoft, p.ok.withValues(alpha: .28)),
      PillTone.warn => (p.warn, p.warnSoft, p.warn.withValues(alpha: .28)),
      PillTone.danger => (
        p.danger,
        p.dangerSoft,
        p.danger.withValues(alpha: .28),
      ),
      PillTone.info => (
        p.indigo,
        Theme.of(context).colorScheme.secondaryContainer,
        p.indigo.withValues(alpha: .24),
      ),
      PillTone.neutral => (p.muted, p.cardSubtle, p.border),
    };
    return DecoratedBox(
      decoration: BoxDecoration(
        color: bg,
        borderRadius: BorderRadius.circular(999),
        border: Border.all(color: border),
      ),
      child: Padding(
        padding: EdgeInsets.symmetric(
          horizontal: compact ? 8 : 10,
          vertical: compact ? 3 : 4,
        ),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          spacing: 5,
          children: [
            if (dot)
              Container(
                width: 7,
                height: 7,
                decoration: BoxDecoration(color: fg, shape: BoxShape.circle),
              ),
            if (icon != null) Icon(icon, size: compact ? 12 : 14, color: fg),
            Flexible(
              child: Text(
                label,
                maxLines: maxLines,
                overflow: maxLines == null
                    ? TextOverflow.clip
                    : TextOverflow.ellipsis,
                style: Theme.of(context).textTheme.labelMedium?.copyWith(
                  color: fg,
                  fontSize: compact ? 11.5 : 12,
                  fontWeight: FontWeight.w600,
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class CockpitKpiCard extends StatelessWidget {
  const CockpitKpiCard({
    super.key,
    required this.icon,
    required this.label,
    required this.value,
    this.subtitle,
    this.subtitleMaxLines = 1,
    this.badge,
    this.trailingVisual,
    this.tone = PillTone.neutral,
    this.accentColor,
    this.onTap,
    this.dense = false,
    this.framed = true,
  });

  final IconData icon;
  final String label;
  final String value;
  final String? subtitle;
  final int subtitleMaxLines;
  final Widget? badge;
  final Widget? trailingVisual;
  final PillTone tone;
  final Color? accentColor;
  final VoidCallback? onTap;
  final bool dense;
  final bool framed;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final theme = Theme.of(context);
    final iconColor =
        accentColor ??
        switch (tone) {
          PillTone.ok => p.ok,
          PillTone.warn => p.warn,
          PillTone.danger => p.danger,
          PillTone.info => p.indigo,
          PillTone.neutral => p.teal,
        };
    final iconBg = iconColor.withValues(
      alpha: theme.brightness == Brightness.dark ? .18 : .11,
    );

    final leftColumn = Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      mainAxisAlignment: framed
          ? MainAxisAlignment.spaceBetween
          : MainAxisAlignment.start,
      spacing: dense ? 4 : 7,
      children: [
        Row(
          spacing: 7,
          children: [
            Container(
              width: dense ? 24 : 26,
              height: dense ? 24 : 26,
              decoration: BoxDecoration(
                color: iconBg,
                borderRadius: BorderRadius.circular(8),
              ),
              child: Icon(icon, size: 15, color: iconColor),
            ),
            Expanded(
              child: Text(
                label,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: theme.textTheme.bodySmall?.copyWith(
                  color: p.muted,
                  fontWeight: FontWeight.w600,
                ),
              ),
            ),
          ],
        ),
        Wrap(
          crossAxisAlignment: WrapCrossAlignment.center,
          spacing: 7,
          runSpacing: 4,
          children: [
            Text(
              value,
              style: theme.textTheme.headlineSmall?.copyWith(
                fontSize: 20,
                fontWeight: FontWeight.w800,
                letterSpacing: -0.4,
                fontFeatures: const [FontFeature.tabularFigures()],
              ),
            ),
            ?badge,
          ],
        ),
        if (subtitle != null && subtitle!.isNotEmpty)
          Text(
            subtitle!,
            maxLines: subtitleMaxLines,
            overflow: TextOverflow.ellipsis,
            style: theme.textTheme.bodySmall?.copyWith(
              color: p.muted,
              fontSize: 11.8,
            ),
          ),
      ],
    );

    final body = Padding(
      padding: EdgeInsets.symmetric(horizontal: 15, vertical: dense ? 10 : 13),
      child: trailingVisual == null
          ? leftColumn
          : Row(
              crossAxisAlignment: CrossAxisAlignment.center,
              spacing: 10,
              children: [
                Expanded(child: leftColumn),
                Flexible(flex: 0, child: trailingVisual!),
              ],
            ),
    );

    final content = onTap == null ? body : InkWell(onTap: onTap, child: body);
    return framed
        ? CockpitCardSurface.card(
            context,
            clipBehavior: Clip.antiAlias,
            child: content,
          )
        : content;
  }
}

class CockpitResponsiveGrid extends StatelessWidget {
  const CockpitResponsiveGrid({
    super.key,
    required this.children,
    this.minItemWidth = 210,
    this.maxColumns = 5,
    this.spacing = 12,
    this.equalHeight = false,
  });

  final List<Widget> children;
  final double minItemWidth;
  final int maxColumns;
  final double spacing;
  final bool equalHeight;

  @override
  Widget build(BuildContext context) {
    if (children.isEmpty) return const SizedBox.shrink();
    return LayoutBuilder(
      builder: (context, constraints) {
        final width = constraints.maxWidth;
        var cols = ((width + spacing) / (minItemWidth + spacing)).floor();
        if (cols < 1) cols = 1;
        if (cols > maxColumns) cols = maxColumns;
        if (cols > children.length) cols = children.length;
        // Avoid awkward 4+1 orphan rows when 5 items fit cleanly in 3+2 or 5
        if (children.length == 5 && cols == 4) cols = 3;
        if (children.length == 6 && cols == 4) cols = 3;
        if (children.length == 6 && cols == 5) cols = 3;

        final rows = <Widget>[];
        for (var i = 0; i < children.length; i += cols) {
          final slice = children.skip(i).take(cols).toList(growable: false);
          final row = Row(
            crossAxisAlignment: equalHeight
                ? CrossAxisAlignment.stretch
                : CrossAxisAlignment.start,
            spacing: spacing,
            children: [
              for (final item in slice) Expanded(child: item),
              for (var pad = slice.length; pad < cols; pad++)
                const Expanded(child: SizedBox.shrink()),
            ],
          );
          rows.add(equalHeight ? IntrinsicHeight(child: row) : row);
        }
        return Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          spacing: spacing,
          children: rows,
        );
      },
    );
  }
}

class CockpitSearchField extends StatelessWidget {
  const CockpitSearchField({
    super.key,
    this.value = '',
    this.controller,
    required this.onChanged,
    required this.hint,
    this.width,
  });

  final String value;
  final TextEditingController? controller;
  final ValueChanged<String> onChanged;
  final String hint;
  final double? width;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final desktop = isDesktopConsole(context);
    final height = desktop ? 32.0 : 38.0;
    final radius = BorderRadius.circular(999);
    final enabledBorder = OutlineInputBorder(
      borderRadius: radius,
      borderSide: BorderSide(color: p.borderStrong),
    );
    final focusedBorder = OutlineInputBorder(
      borderRadius: radius,
      borderSide: BorderSide(color: p.teal, width: 1.6),
    );
    final field = TextFormField(
      initialValue: controller == null ? value : null,
      controller: controller,
      onChanged: onChanged,
      textAlignVertical: TextAlignVertical.center,
      style: TextStyle(fontSize: desktop ? 13 : 14, color: p.ink),
      decoration: InputDecoration(
        hintText: tr(context, hint),
        hintStyle: TextStyle(fontSize: desktop ? 13 : 14, color: p.muted),
        prefixIcon: Icon(Icons.search_rounded, size: desktop ? 16 : 18),
        prefixIconConstraints: BoxConstraints(
          minWidth: desktop ? 32 : 36,
          minHeight: height,
          maxHeight: height,
        ),
        isDense: true,
        filled: true,
        fillColor: p.cardSubtle,
        contentPadding: const EdgeInsetsDirectional.only(end: 12),
        constraints: BoxConstraints.tightFor(height: height),
        border: enabledBorder,
        enabledBorder: enabledBorder,
        focusedBorder: focusedBorder,
      ),
    );
    return SizedBox(width: width, height: height, child: field);
  }
}

class CockpitPanelHeader extends StatelessWidget {
  const CockpitPanelHeader({
    super.key,
    required this.title,
    this.subtitle,
    this.icon,
    this.trailing,
  });

  final String title;
  final String? subtitle;
  final IconData? icon;
  final Widget? trailing;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final theme = Theme.of(context);
    return Wrap(
      alignment: WrapAlignment.spaceBetween,
      crossAxisAlignment: WrapCrossAlignment.center,
      spacing: 12,
      runSpacing: 8,
      children: [
        Row(
          mainAxisSize: MainAxisSize.min,
          spacing: 8,
          children: [
            if (icon != null)
              Container(
                width: 28,
                height: 28,
                decoration: BoxDecoration(
                  color: p.teal.withValues(alpha: .12),
                  borderRadius: BorderRadius.circular(8),
                ),
                child: Icon(icon, size: 16, color: p.teal),
              ),
            Flexible(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                spacing: 2,
                children: [
                  Semantics(
                    header: true,
                    child: Text(
                      tr(context, title),
                      style: theme.textTheme.titleLarge,
                    ),
                  ),
                  if (subtitle != null)
                    Text(
                      tr(context, subtitle!),
                      style: theme.textTheme.bodySmall?.copyWith(
                        color: p.muted,
                      ),
                    ),
                ],
              ),
            ),
          ],
        ),
        ?trailing,
      ],
    );
  }
}

class ManageNetworkButton extends StatelessWidget {
  const ManageNetworkButton({super.key, required this.onPressed});

  final VoidCallback? onPressed;

  @override
  Widget build(BuildContext context) => TextButton.icon(
    onPressed: onPressed,
    style: compactCockpitButtonStyle(context).copyWith(
      minimumSize: const WidgetStatePropertyAll(Size(0, 26)),
      padding: const WidgetStatePropertyAll(
        EdgeInsets.symmetric(horizontal: 7, vertical: 4),
      ),
      iconSize: const WidgetStatePropertyAll(13),
      textStyle: WidgetStatePropertyAll(Theme.of(context).textTheme.labelSmall),
    ),
    icon: const Icon(Icons.policy_outlined),
    label: Text(tr(context, 'Manage network')),
  );
}

class LastPeerPing extends StatelessWidget {
  const LastPeerPing({super.key, required this.result});

  final String result;

  @override
  Widget build(BuildContext context) {
    final label = '${tr(context, 'Last Ping')}: $result';
    return Tooltip(
      message: label,
      child: Text(
        label,
        maxLines: 2,
        overflow: TextOverflow.ellipsis,
        style: Theme.of(context).textTheme.bodySmall
            ?.copyWith(color: CockpitPalette.of(context).muted),
      ),
    );
  }
}
