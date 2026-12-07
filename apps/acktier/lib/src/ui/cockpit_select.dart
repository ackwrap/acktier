part of 'cockpit_forms.dart';

class _CockpitSelectFormField<T> extends FormField<T> {
  const _CockpitSelectFormField({
    super.key,
    super.initialValue,
    super.enabled,
    required this.onChanged,
    required super.builder,
  });

  final ValueChanged<T?>? onChanged;

  @override
  FormFieldState<T> createState() => _CockpitSelectFormFieldState<T>();
}

class _CockpitSelectFormFieldState<T> extends FormFieldState<T> {
  _CockpitSelectFormField<T> get _select =>
      widget as _CockpitSelectFormField<T>;

  @override
  void didChange(T? value) {
    super.didChange(value);
    _select.onChanged?.call(value);
  }

  @override
  void didUpdateWidget(FormField<T> oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.initialValue != widget.initialValue) {
      setValue(widget.initialValue);
    }
  }

  @override
  void reset() {
    super.reset();
    _select.onChanged?.call(value);
  }
}

typedef _SelectMenuRoom = ({
  double width,
  double height,
  double heightAbove,
  double offset,
});

class _CockpitSelectTrigger<T> extends StatefulWidget {
  const _CockpitSelectTrigger({
    required this.items,
    required this.field,
    this.selectedItemBuilder,
  });

  final List<DropdownMenuItem<T>> items;
  final FormFieldState<T> field;
  final DropdownButtonBuilder? selectedItemBuilder;

  @override
  State<_CockpitSelectTrigger<T>> createState() =>
      _CockpitSelectTriggerState<T>();
}

class _CockpitSelectTriggerState<T> extends State<_CockpitSelectTrigger<T>> {
  static const _gap = 4.0;
  static const _screenMargin = 8.0;
  final _menu = MenuController();
  final _focus = FocusNode(debugLabel: 'CockpitSelectField');
  final _anchor = GlobalKey();
  final _content = GlobalKey();
  _SelectMenuRoom? _room;
  bool _opening = false;

  bool get _enabled => widget.field.widget.enabled;

  @override
  void dispose() {
    _focus.dispose();
    super.dispose();
  }

  _SelectMenuRoom? _measure() {
    final anchor = _anchor.currentContext?.findRenderObject();
    final content = _content.currentContext;
    final overlay = Overlay.of(context, rootOverlay: true);
    final space = overlay.context.findRenderObject();
    final border = content == null ? null : InputDecorator.containerOf(content);
    if (anchor is! RenderBox || space is! RenderBox || border == null) {
      return null;
    }
    final fieldBottom = border
        .localToGlobal(Offset(0, border.size.height), ancestor: space)
        .dy;
    final fieldTop = border.localToGlobal(Offset.zero, ancestor: space).dy;
    final anchorBottom = anchor
        .localToGlobal(Offset(0, anchor.size.height), ancestor: space)
        .dy;
    final media = MediaQuery.of(overlay.context);
    final bottom =
        space.size.height - media.padding.bottom - media.viewInsets.bottom;
    return (
      width: border.size.width,
      height: bottom - fieldBottom - _gap - _screenMargin,
      heightAbove:
          fieldTop -
          media.padding.top -
          media.viewInsets.top -
          _gap -
          _screenMargin,
      offset: fieldBottom - anchorBottom + _gap,
    );
  }

  Future<void> _toggle() async {
    if (!_enabled || _opening) return;
    if (_menu.isOpen) {
      _menu.close();
      return;
    }
    _focus.requestFocus();
    var room = _measure();
    if (room == null) return;
    final anchor = _anchor.currentContext!;
    if (room.height < 42 && Scrollable.maybeOf(anchor) != null) {
      _opening = true;
      try {
        await Scrollable.ensureVisible(anchor, alignment: 0.2);
        await WidgetsBinding.instance.endOfFrame;
      } finally {
        _opening = false;
      }
      if (!mounted || !_enabled) return;
      room = _measure();
    }
    if (room == null) return;
    setState(() => _room = room);
    _menu.open();
  }

  void _refresh() {
    if (mounted) setState(() {});
  }

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final theme = Theme.of(context);
    final items = widget.items;
    final field = widget.field;
    final enabled = _enabled;
    final controlHeight = cockpitControlHeight(context);
    const fontSize = 13.0;
    final densityPad = theme.visualDensity.baseSizeAdjustment.dy / 2;
    final verticalPad = math.max(
      0.0,
      (controlHeight - fontSize * 1.25) / 2 - densityPad,
    );
    final selected = items.indexWhere((item) => item.value == field.value);
    final selectedWidgets = widget.selectedItemBuilder?.call(context);
    final selectedChild = selected < 0
        ? const SizedBox.shrink()
        : (selectedWidgets != null && selected < selectedWidgets.length
              ? selectedWidgets[selected]
              : items[selected].child);
    final focusIndex = selected >= 0 && items[selected].enabled
        ? selected
        : items.indexWhere((item) => item.enabled);
    final style = theme.textTheme.bodyMedium?.copyWith(
      color: enabled ? p.ink : p.muted,
      fontSize: fontSize,
      height: 1.25,
    );
    final room = _room;
    // Let MenuAnchor flip upward when a usable menu cannot fit below.
    final menuHeight = room == null
        ? null
        : room.height >= 42
        ? room.height
        : math.max(42.0, room.heightAbove);
    return MenuAnchor(
      controller: _menu,
      childFocusNode: _focus,
      useRootOverlay: true,
      consumeOutsideTap: true,
      crossAxisUnconstrained: false,
      alignmentOffset: Offset(0, room?.offset ?? _gap),
      reservedPadding: const EdgeInsets.all(_screenMargin),
      style: MenuStyle(
        alignment: AlignmentDirectional.bottomStart,
        minimumSize: const WidgetStatePropertyAll(Size.zero),
        fixedSize: room == null
            ? null
            : WidgetStatePropertyAll(Size(room.width, double.infinity)),
        maximumSize: menuHeight == null
            ? null
            : WidgetStatePropertyAll(Size(double.infinity, menuHeight)),
        visualDensity: VisualDensity.standard,
        padding: WidgetStatePropertyAll(
          EdgeInsets.symmetric(
            vertical: menuHeight == null || menuHeight >= 48 ? 4 : 0,
          ),
        ),
        shape: WidgetStatePropertyAll(
          RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
        ),
        side: WidgetStatePropertyAll(BorderSide(color: p.border)),
        backgroundColor: WidgetStatePropertyAll(p.elevated),
        surfaceTintColor: const WidgetStatePropertyAll(Colors.transparent),
        elevation: const WidgetStatePropertyAll(8),
      ),
      onOpen: _refresh,
      onClose: _refresh,
      menuChildren: [
        for (final (index, item) in items.indexed)
          Semantics(
            selected: index == selected,
            enabled: enabled && item.enabled,
            child: MenuItemButton(
              autofocus: index == focusIndex,
              style: ButtonStyle(
                minimumSize: const WidgetStatePropertyAll(Size(0, 32)),
                tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                padding: const WidgetStatePropertyAll(
                  EdgeInsets.symmetric(horizontal: 12),
                ),
                textStyle: WidgetStatePropertyAll(style),
                foregroundColor: WidgetStatePropertyAll(
                  item.enabled ? p.ink : p.disabledText,
                ),
                backgroundColor: WidgetStateProperty.resolveWith((states) {
                  if (index == selected) {
                    return Color.alphaBlend(p.accentWash, p.elevated);
                  }
                  if (states.contains(WidgetState.hovered)) {
                    return p.sidebarHover;
                  }
                  return Colors.transparent;
                }),
                overlayColor: const WidgetStatePropertyAll(Colors.transparent),
                splashFactory: NoSplash.splashFactory,
              ),
              onPressed: enabled && item.enabled
                  ? () {
                      item.onTap?.call();
                      field.didChange(item.value);
                    }
                  : null,
              trailingIcon: index == selected
                  ? Icon(Icons.check_rounded, size: 14, color: p.teal)
                  : null,
              child: item.child,
            ),
          ),
      ],
      child: FocusableActionDetector(
        key: _anchor,
        enabled: enabled,
        focusNode: _focus,
        mouseCursor: enabled ? SystemMouseCursors.click : MouseCursor.defer,
        onFocusChange: (_) => _refresh(),
        shortcuts: const {
          SingleActivator(LogicalKeyboardKey.arrowDown): ActivateIntent(),
        },
        actions: {
          ActivateIntent: CallbackAction<ActivateIntent>(
            onInvoke: (_) {
              unawaited(_toggle());
              return null;
            },
          ),
        },
        child: Semantics(
          button: true,
          enabled: enabled,
          expanded: _menu.isOpen,
          child: GestureDetector(
            behavior: HitTestBehavior.opaque,
            onTap: enabled ? () => unawaited(_toggle()) : null,
            child: InputDecorator(
              baseStyle: style,
              isFocused: enabled && (_focus.hasFocus || _menu.isOpen),
              isEmpty: selected < 0,
              decoration: InputDecoration(
                isDense: true,
                enabled: enabled,
                constraints: const BoxConstraints(),
                contentPadding: EdgeInsets.symmetric(
                  horizontal: 12,
                  vertical: verticalPad,
                ),
              ),
              child: Row(
                key: _content,
                spacing: 8,
                children: [
                  Expanded(
                    child: SizedBox(
                      height: fontSize * 1.25,
                      child: Align(
                        alignment: AlignmentDirectional.centerStart,
                        child: DefaultTextStyle(
                          style: style ?? const TextStyle(fontSize: fontSize),
                          overflow: TextOverflow.ellipsis,
                          maxLines: 1,
                          child: selectedChild,
                        ),
                      ),
                    ),
                  ),
                  Icon(
                    Icons.keyboard_arrow_down_rounded,
                    size: 16,
                    color: p.muted,
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}
