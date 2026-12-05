import 'package:material_ui/material_ui.dart';

import 'cockpit_widgets.dart';
import 'theme.dart';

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
    final singleLine = maxLines == 1 && (minLines ?? 1) == 1;
    final textStyle = (desktop ? theme.textTheme.bodyMedium : theme.textTheme.bodyLarge)
        ?.copyWith(
          color: enabled ? p.ink : p.muted,
          fontFamily: monospace ? 'monospace' : null,
          fontSize: monospace ? 12.5 : (desktop ? 13 : 14),
        );
    final decoration = InputDecoration(
      isDense: singleLine ? true : null,
      constraints: singleLine
          ? BoxConstraints(minHeight: desktop ? 36 : 42)
          : null,
      contentPadding: singleLine
          ? EdgeInsets.symmetric(horizontal: 12, vertical: desktop ? 9 : 11)
          : null,
      hintText: hint,
      hintStyle: theme.textTheme.bodySmall?.copyWith(
        color: p.muted.withValues(alpha: .72),
        fontFamily: monospace ? 'monospace' : null,
        fontSize: monospace ? 12.2 : 12.8,
      ),
      errorText: errorText,
      helperText: helperText,
      helperMaxLines: 2,
      helperStyle: helperStyle,
      prefixIcon: prefixIcon,
      suffixIcon: suffixIcon,
      prefixIconConstraints: prefixIcon == null
          ? null
          : BoxConstraints(minWidth: desktop ? 36 : 40),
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
            style: textStyle,
            decoration: decoration,
          );

    if (label == null && labelTrailing == null) return field;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      mainAxisSize: MainAxisSize.min,
      spacing: 5,
      children: [
        Row(
          spacing: 8,
          children: [
            if (label != null)
              Expanded(
                child: Text(
                  label!,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: theme.textTheme.labelMedium?.copyWith(
                    color: p.muted,
                    fontWeight: FontWeight.w600,
                  ),
                ),
              )
            else
              const Spacer(),
            ?labelTrailing,
          ],
        ),
        field,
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
    this.isExpanded = true,
  });

  final Key? fieldKey;
  final T? value;
  final String? label;
  final List<DropdownMenuItem<T>> items;
  final ValueChanged<T?>? onChanged;
  final bool isExpanded;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final theme = Theme.of(context);
    final desktop = isDesktopConsole(context);
    final control = DropdownButtonFormField<T>(
      key: fieldKey,
      initialValue: value,
      isExpanded: isExpanded,
      isDense: true,
      iconSize: desktop ? 18 : 20,
      style: (desktop ? theme.textTheme.bodyMedium : theme.textTheme.bodyLarge)
          ?.copyWith(color: p.ink, fontSize: desktop ? 13 : 14),
      decoration: InputDecoration(
        isDense: true,
        constraints: BoxConstraints(minHeight: desktop ? 36 : 42),
        contentPadding: EdgeInsets.symmetric(
          horizontal: 12,
          vertical: desktop ? 10 : 12,
        ),
      ),
      items: items,
      onChanged: onChanged,
    );
    if (label == null) return control;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      mainAxisSize: MainAxisSize.min,
      spacing: 5,
      children: [
        Text(
          label!,
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: theme.textTheme.labelMedium?.copyWith(
            color: p.muted,
            fontWeight: FontWeight.w600,
          ),
        ),
        control,
      ],
    );
  }
}

/// Compact desktop-scaled switch row wrapping [ListTile] cleanly.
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
    final body = Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      mainAxisSize: MainAxisSize.min,
      children: [
        ListTileTheme(
          data: ListTileThemeData(
            minVerticalPadding: desktop ? 2 : 4,
            horizontalTitleGap: 8,
          ),
          child: ListTile(
            dense: true,
            visualDensity: const VisualDensity(horizontal: -2, vertical: -2),
            contentPadding: EdgeInsets.zero,
            onTap: onChanged == null ? null : () => onChanged!(!value),
            title: Row(
              spacing: 8,
              children: [
                Flexible(
                  child: Text(
                    title,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: theme.textTheme.titleSmall?.copyWith(
                      fontSize: desktop ? 13 : 13.5,
                    ),
                  ),
                ),
                ?trailing,
              ],
            ),
            subtitle: subtitle == null
                ? null
                : Text(
                    subtitle!,
                    style: theme.textTheme.bodySmall?.copyWith(color: p.muted),
                  ),
            trailing: SizedBox(
              width: desktop ? 40 : 46,
              height: desktop ? 24 : 28,
              child: FittedBox(
                fit: BoxFit.contain,
                child: Switch(value: value, onChanged: onChanged),
              ),
            ),
          ),
        ),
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
