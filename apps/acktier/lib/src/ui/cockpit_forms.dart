import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import 'cockpit_widgets.dart';
import 'theme.dart';

part 'cockpit_select.dart';

double cockpitControlHeight(BuildContext context) {
  final base = isDesktopConsole(context) ? 34.0 : 42.0;
  final scale = MediaQuery.textScalerOf(context).scale(14) / 14;
  return scale > 1.0 ? (base * scale).ceilToDouble() : base;
}

/// Desktop-grade text input with external label (no floating-label notches).
class CockpitField extends StatelessWidget {
  const CockpitField({
    super.key,
    this.controller,
    this.initialValue,
    this.label,
    this.hint,
    this.errorText,
    this.helperText,
    this.helperStyle,
    this.prefixIcon,
    this.suffixIcon,
    this.labelTrailing,
    this.validator,
    this.onChanged,
    this.onSubmitted,
    this.onSaved,
    this.obscureText = false,
    this.readOnly = false,
    this.enabled = true,
    this.autofocus = false,
    this.monospace = false,
    this.autocorrect = true,
    this.enableSuggestions = true,
    this.minLines,
    this.maxLines = 1,
    this.maxLength,
    this.keyboardType,
    this.textInputAction,
    this.autofillHints,
  });

  final TextEditingController? controller;
  final String? initialValue;
  final String? label;
  final String? hint;
  final String? errorText;
  final String? helperText;
  final TextStyle? helperStyle;
  final Widget? prefixIcon;
  final Widget? suffixIcon;
  final Widget? labelTrailing;
  final FormFieldValidator<String>? validator;
  final ValueChanged<String>? onChanged;
  final ValueChanged<String>? onSubmitted;
  final FormFieldSetter<String>? onSaved;
  final bool obscureText;
  final bool readOnly;
  final bool enabled;
  final bool autofocus;
  final bool monospace;
  final bool autocorrect;
  final bool enableSuggestions;
  final int? minLines;
  final int maxLines;
  final int? maxLength;
  final TextInputType? keyboardType;
  final TextInputAction? textInputAction;
  final Iterable<String>? autofillHints;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final theme = Theme.of(context);
    final desktop = isDesktopConsole(context);
    final controlHeight = cockpitControlHeight(context);
    final singleLine = maxLines == 1 && (minLines ?? 1) == 1;
    final fontSize = monospace ? 12.5 : (desktop ? 13.0 : 14.0);
    final densityPad = theme.visualDensity.baseSizeAdjustment.dy / 2;
    final verticalPad = math.max(
      0.0,
      (controlHeight - fontSize * 1.25) / 2 - densityPad,
    );
    final textStyle =
        (desktop ? theme.textTheme.bodyMedium : theme.textTheme.bodyLarge)
            ?.copyWith(
              color: enabled ? p.ink : p.muted,
              fontFamily: monospace ? 'monospace' : null,
              fontSize: fontSize,
              height: 1.25,
            );
    final strut = singleLine
        ? StrutStyle(fontSize: fontSize, height: 1.25, forceStrutHeight: true)
        : null;
    final decoration = InputDecoration(
      isDense: singleLine ? true : null,
      constraints: singleLine ? const BoxConstraints() : null,
      contentPadding: singleLine
          ? EdgeInsets.symmetric(horizontal: 12, vertical: verticalPad)
          : null,
      hintText: hint,
      hintStyle: theme.textTheme.bodySmall?.copyWith(
        color: p.muted.withValues(alpha: .72),
        fontFamily: monospace ? 'monospace' : null,
        fontSize: monospace ? 12.2 : 12.8,
        height: 1.25,
      ),
      errorText: errorText,
      helperText: helperText,
      helperMaxLines: 2,
      helperStyle: helperStyle,
      prefixIcon: prefixIcon,
      suffixIcon: suffixIcon,
      prefixIconConstraints: prefixIcon == null
          ? null
          : BoxConstraints(
              minWidth: desktop ? 36 : 40,
              maxHeight: controlHeight,
            ),
    );

    final field = validator != null || initialValue != null || onSaved != null
        ? TextFormField(
            controller: controller,
            initialValue: controller == null ? initialValue : null,
            validator: validator,
            onChanged: onChanged,
            onFieldSubmitted: onSubmitted,
            onSaved: onSaved,
            obscureText: obscureText,
            readOnly: readOnly,
            enabled: enabled,
            autofocus: autofocus,
            autocorrect: autocorrect,
            enableSuggestions: enableSuggestions,
            minLines: obscureText ? 1 : minLines,
            maxLines: obscureText ? 1 : maxLines,
            maxLength: maxLength,
            keyboardType: keyboardType,
            textInputAction: textInputAction,
            autofillHints: autofillHints,
            textAlignVertical: singleLine ? TextAlignVertical.center : null,
            strutStyle: strut,
            style: textStyle,
            decoration: decoration,
          )
        : TextField(
            controller: controller,
            onChanged: onChanged,
            onSubmitted: onSubmitted,
            obscureText: obscureText,
            readOnly: readOnly,
            enabled: enabled,
            autofocus: autofocus,
            autocorrect: autocorrect,
            enableSuggestions: enableSuggestions,
            minLines: obscureText ? 1 : minLines,
            maxLines: obscureText ? 1 : maxLines,
            maxLength: maxLength,
            keyboardType: keyboardType,
            textInputAction: textInputAction,
            autofillHints: autofillHints,
            textAlignVertical: singleLine ? TextAlignVertical.center : null,
            strutStyle: strut,
            style: textStyle,
            decoration: decoration,
          );

    final fieldLabel = label;
    if (fieldLabel == null && labelTrailing == null) return field;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      mainAxisSize: MainAxisSize.min,
      spacing: 5,
      children: [
        Row(
          spacing: 8,
          children: [
            if (fieldLabel != null)
              Expanded(
                child: ExcludeSemantics(
                  child: Text(
                    fieldLabel,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: theme.textTheme.labelMedium?.copyWith(
                      color: p.muted,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                ),
              )
            else
              const Spacer(),
            ?labelTrailing,
          ],
        ),
        Semantics(label: fieldLabel, child: field),
      ],
    );
  }
}

/// Select dropdown paired with the same external label height as [CockpitField].
class CockpitSelectField<T> extends StatelessWidget {
  const CockpitSelectField({
    super.key,
    this.fieldKey,
    this.value,
    this.label,
    required this.items,
    required this.onChanged,
    this.selectedItemBuilder,
    this.isExpanded = true,
  });

  final Key? fieldKey;
  final T? value;
  final String? label;
  final List<DropdownMenuItem<T>> items;
  final ValueChanged<T?>? onChanged;
  final DropdownButtonBuilder? selectedItemBuilder;
  final bool isExpanded;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final theme = Theme.of(context);
    final desktop = isDesktopConsole(context);
    final controlHeight = cockpitControlHeight(context);
    final fontSize = desktop ? 13.0 : 14.0;
    final densityPad = theme.visualDensity.baseSizeAdjustment.dy / 2;
    final dropdownInner = math.max(24.0, fontSize * 1.25);
    final verticalPad = math.max(
      0.0,
      (controlHeight - dropdownInner) / 2 - densityPad,
    );
    final control = desktop
        ? _CockpitSelectFormField<T>(
            key: fieldKey,
            initialValue: value,
            enabled: onChanged != null && items.isNotEmpty,
            onChanged: onChanged,
            builder: (field) => _CockpitSelectTrigger<T>(
              items: items,
              field: field,
              selectedItemBuilder: selectedItemBuilder,
            ),
          )
        : DropdownButtonFormField<T>(
            key: fieldKey,
            initialValue: value,
            isExpanded: isExpanded,
            isDense: true,
            itemHeight: selectedItemBuilder != null ? null : kMinInteractiveDimension,
            selectedItemBuilder: selectedItemBuilder,
            dropdownColor: p.elevated,
            borderRadius: BorderRadius.circular(p.radiusField),
            alignment: AlignmentDirectional.centerStart,
            iconSize: 18,
            icon: Icon(
              Icons.keyboard_arrow_down_rounded,
              size: 18,
              color: p.muted,
            ),
            style: theme.textTheme.bodyLarge?.copyWith(
              color: p.ink,
              fontSize: fontSize,
              height: 1.25,
            ),
            decoration: InputDecoration(
              isDense: true,
              constraints: const BoxConstraints(),
              contentPadding: EdgeInsets.symmetric(
                horizontal: 12,
                vertical: verticalPad,
              ),
            ),
            items: items,
            onChanged: onChanged,
          );
    final fieldLabel = label;
    if (fieldLabel == null) return control;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      mainAxisSize: MainAxisSize.min,
      spacing: 5,
      children: [
        ExcludeSemantics(
          child: Text(
            fieldLabel,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: theme.textTheme.labelMedium?.copyWith(
              color: p.muted,
              fontWeight: FontWeight.w600,
            ),
          ),
        ),
        Semantics(label: fieldLabel, child: control),
      ],
    );
  }
}

/// Compact switch row with a single focus stop and optional details below.
class CockpitSwitchTile extends StatelessWidget {
  const CockpitSwitchTile({
    super.key,
    required this.title,
    this.subtitle,
    required this.value,
    required this.onChanged,
    this.framed = true,
    this.bottomChild,
    this.errorChild,
    this.trailing,
  });

  final String title;
  final String? subtitle;
  final bool value;
  final ValueChanged<bool>? onChanged;
  final bool framed;
  final Widget? bottomChild;
  final Widget? errorChild;
  final Widget? trailing;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final theme = Theme.of(context);
    final desktop = isDesktopConsole(context);
    final tile = MergeSemantics(
      child: MouseRegion(
        cursor: onChanged == null
            ? MouseCursor.defer
            : SystemMouseCursors.click,
        child: GestureDetector(
          behavior: HitTestBehavior.opaque,
          onTap: onChanged == null ? null : () => onChanged!(!value),
          child: ListTile(
            dense: true,
            visualDensity: const VisualDensity(horizontal: -2, vertical: -2),
            contentPadding: EdgeInsets.zero,
            minVerticalPadding: desktop ? 2 : 4,
            horizontalTitleGap: 8,
            title: Text(
              title,
              style: theme.textTheme.titleSmall?.copyWith(
                fontSize: desktop ? 13 : 13.5,
              ),
            ),
            subtitle: subtitle == null
                ? null
                : Text(
                    subtitle!,
                    style: theme.textTheme.bodySmall?.copyWith(color: p.muted),
                  ),
            trailing: Transform.scale(
              scale: desktop ? 0.76 : 0.9,
              alignment: AlignmentDirectional.centerEnd,
              child: Switch(
                value: value,
                onChanged: onChanged,
                materialTapTargetSize: MaterialTapTargetSize.shrinkWrap,
              ),
            ),
          ),
        ),
      ),
    );

    final body = Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      mainAxisSize: MainAxisSize.min,
      children: [
        if (trailing case final accessory?)
          // Keep an interactive accessory outside the switch's merged semantics.
          Row(
            spacing: 8,
            children: [
              Expanded(child: tile),
              accessory,
            ],
          )
        else
          tile,
        if (bottomChild != null)
          Padding(
            padding: const EdgeInsets.only(top: 2, bottom: 10),
            child: bottomChild!,
          ),
        if (errorChild != null)
          Padding(
            padding: const EdgeInsets.only(bottom: 10),
            child: errorChild!,
          ),
      ],
    );

    if (!framed) return body;
    return CockpitInsetBox(
      tone: PillTone.neutral,
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 3),
      child: body,
    );
  }
}
