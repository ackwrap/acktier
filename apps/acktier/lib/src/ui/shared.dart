import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import 'cockpit_widgets.dart';
import 'theme.dart';

String formatBytesCompact(int bytes) {
  if (bytes <= 0) return '0 B';
  var amount = bytes.toDouble();
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  var unit = 0;
  while (amount >= 1024 && unit < units.length - 1) {
    amount /= 1024;
    unit++;
  }
  return '${amount.toStringAsFixed(unit == 0 ? 0 : 2)} ${units[unit]}';
}

/// Optional host sizing for node workbench pages, including the log view.
/// Unspecified values use the standalone client's responsive defaults.
class AckTierWorkbenchLayout extends InheritedWidget {
  const AckTierWorkbenchLayout({
    super.key,
    this.maxWidth,
    this.padding,
    required super.child,
  }) : assert(maxWidth == null || maxWidth >= 0);

  /// Content width after [padding]. Use [double.infinity] to fill the parent.
  final double? maxWidth;

  /// Insets inside the safe area. Use [EdgeInsets.zero] for host-owned spacing.
  final EdgeInsetsGeometry? padding;

  static AckTierWorkbenchLayout? maybeOf(BuildContext context) =>
      context.dependOnInheritedWidgetOfExactType<AckTierWorkbenchLayout>();

  @override
  bool updateShouldNotify(AckTierWorkbenchLayout oldWidget) =>
      maxWidth != oldWidget.maxWidth || padding != oldWidget.padding;
}

/// Nested pages share the width and insets already applied by the studio.
class WorkbenchContent extends InheritedWidget {
  const WorkbenchContent({super.key, required super.child});

  static bool contains(BuildContext context) =>
      context.dependOnInheritedWidgetOfExactType<WorkbenchContent>() != null;

  @override
  bool updateShouldNotify(WorkbenchContent oldWidget) => false;
}

class AppPage extends StatelessWidget {
  const AppPage({super.key, required this.children})
    : body = null,
      workbench = false;

  const AppPage.workbench({super.key, required this.children})
    : body = null,
      workbench = true;

  const AppPage.fill({
    super.key,
    required Widget this.body,
    this.workbench = false,
  }) : children = const [];

  final List<Widget> children;
  final Widget? body;
  final bool workbench;

  @override
  Widget build(BuildContext context) {
    final desktop = isDesktopConsole(context);
    final nested = WorkbenchContent.contains(context);
    final layout = workbench ? AckTierWorkbenchLayout.maybeOf(context) : null;
    final maxWidth =
        layout?.maxWidth ??
        (workbench && desktop
            ? nodeWorkbenchWidth
            : (desktop ? desktopContentWidth : 1280.0));
    return SafeArea(
      child: LayoutBuilder(
        builder: (context, constraints) {
          final padding = nested
              ? EdgeInsets.zero
              : layout?.padding ??
                    EdgeInsets.symmetric(
                      horizontal:
                          workbench && desktop && constraints.maxWidth >= 800
                          ? nodeWorkbenchGutter
                          : constraints.maxWidth >= 800
                          ? (desktop ? desktopGutter : 24)
                          : 14,
                      vertical: 16,
                    );
          final content = Center(
            child: ConstrainedBox(
              constraints: BoxConstraints(
                maxWidth: nested ? double.infinity : maxWidth,
              ),
              child:
                  body ??
                  Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    spacing: workbench ? 12 : 14,
                    children: children,
                  ),
            ),
          );
          if (body != null) {
            return Padding(padding: padding, child: content);
          }
          return ListView(padding: padding, children: [content]);
        },
      ),
    );
  }
}

class SectionTitle extends StatelessWidget {
  const SectionTitle(this.title, {super.key});
  final String title;

  @override
  Widget build(BuildContext context) => Semantics(
    header: true,
    child: Text(
      tr(context, title),
      style: Theme.of(context).textTheme.titleLarge,
    ),
  );
}

class KeyValueRow extends StatelessWidget {
  const KeyValueRow({
    super.key,
    required this.label,
    required this.value,
    this.selectable = false,
    this.compact = false,
  });

  final String label;
  final String value;
  final bool selectable;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final valueStyle =
        (compact ? theme.textTheme.bodySmall : theme.textTheme.titleSmall)
            ?.copyWith(
              fontWeight: FontWeight.w600,
              fontFeatures: const [FontFeature.tabularFigures()],
            );
    return DecoratedBox(
      decoration: BoxDecoration(
        border: Border(
          top: BorderSide(color: theme.colorScheme.outlineVariant),
        ),
      ),
      child: Padding(
        padding: EdgeInsets.symmetric(vertical: compact ? 8 : 8),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          spacing: 12,
          children: [
            Expanded(
              flex: compact ? 2 : 1,
              child: Text(
                tr(context, label),
                style: (compact ? theme.textTheme.bodySmall : const TextStyle())
                    ?.copyWith(color: theme.colorScheme.onSurfaceVariant),
              ),
            ),
            Expanded(
              flex: 3,
              child: selectable
                  ? SelectableText(
                      value,
                      textAlign: TextAlign.end,
                      style: valueStyle,
                    )
                  : Text(value, textAlign: TextAlign.end, style: valueStyle),
            ),
          ],
        ),
      ),
    );
  }
}

class ButtonRow extends StatelessWidget {
  const ButtonRow({super.key, required this.children});
  final List<Widget> children;

  @override
  Widget build(BuildContext context) => Wrap(
    spacing: 8,
    runSpacing: 8,
    crossAxisAlignment: WrapCrossAlignment.center,
    children: children,
  );
}

class RecordIcon extends StatelessWidget {
  const RecordIcon(this.icon, {super.key});

  final IconData icon;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    return Container(
      width: 32,
      height: 32,
      decoration: BoxDecoration(
        color: p.cardSubtle,
        borderRadius: BorderRadius.circular(9),
        border: Border.all(color: p.border),
      ),
      child: Icon(icon, size: 17, color: p.teal),
    );
  }
}

class EmptyState extends StatelessWidget {
  const EmptyState({
    super.key,
    this.icon = Icons.inbox_outlined,
    this.message = 'No entries',
  });

  final IconData icon;
  final String message;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    return DecoratedBox(
      decoration: BoxDecoration(
        color: p.cardSubtle,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: p.border),
      ),
      child: Padding(
        padding: const EdgeInsets.all(20),
        child: Row(
          spacing: 12,
          children: [
            RecordIcon(icon),
            Expanded(
              child: Text(
                tr(context, message),
                style: Theme.of(context).textTheme.titleSmall
                    ?.copyWith(color: p.muted),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class RecordTile extends StatelessWidget {
  const RecordTile({
    super.key,
    required this.title,
    this.subtitle,
    required this.record,
    this.action,
    this.trailingBadge,
    this.icon = Icons.description_outlined,
    this.compact = false,
  });

  final String title;
  final String? subtitle;
  final Json record;
  final Widget? action;
  final Widget? trailingBadge;
  final IconData icon;
  final bool compact;

  @override
  Widget build(BuildContext context) => DecoratedBox(
    decoration: BoxDecoration(
      border: Border(
        bottom: BorderSide(color: Theme.of(context).colorScheme.outlineVariant),
      ),
    ),
    child: ExpansionTile(
      dense: compact ? true : null,
      minTileHeight: compact ? 48 : null,
      leading: compact ? null : RecordIcon(icon),
      title: Wrap(
        crossAxisAlignment: WrapCrossAlignment.center,
        spacing: 8,
        runSpacing: 4,
        children: [
          Text(title, style: Theme.of(context).textTheme.titleSmall),
          if (compact && subtitle != null)
            Text(
              subtitle!,
              overflow: TextOverflow.ellipsis,
              style: Theme.of(context).textTheme.bodySmall
                  ?.copyWith(fontFamily: 'monospace'),
            ),
          ?trailingBadge,
        ],
      ),
      subtitle: compact || subtitle == null
          ? null
          : Text(subtitle!, overflow: TextOverflow.ellipsis),
      tilePadding: EdgeInsets.symmetric(vertical: compact ? 0 : 4),
      shape: const Border(),
      collapsedShape: const Border(),
      childrenPadding: const EdgeInsets.only(bottom: 14),
      expandedCrossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (action case final button?)
          Padding(
            padding: const EdgeInsets.only(bottom: 10),
            child: Align(
              alignment: AlignmentDirectional.centerStart,
              child: button,
            ),
          ),
        JsonView(record),
      ],
    ),
  );
}

typedef RunTask = Future<void> Function(
  Future<void> Function() task, {
  bool reload,
});

class DataPage<T> extends StatefulWidget {
  const DataPage({
    super.key,
    this.title,
    this.description,
    this.desktopPanel = true,
    this.refreshInContent = false,
    required this.load,
    required this.builder,
  });

  final String? title;
  final String? description;
  final bool desktopPanel;
  final bool refreshInContent;
  final Future<T> Function() load;
  final List<Widget> Function(BuildContext, T, RunTask, bool) builder;

  @override
  State<DataPage<T>> createState() => _DataPageState<T>();
}

class _DataPageState<T> extends State<DataPage<T>> {
  T? _value;
  Object? _error;
  bool _busy = true;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    try {
      final value = await widget.load();
      if (!mounted) return;
      setState(() => _value = value);
    } catch (error) {
      if (mounted) setState(() => _error = error);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _run(Future<void> Function() task, {bool reload = true}) async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await task();
    } catch (error) {
      if (mounted) setState(() => _error = error);
    }
    if (!mounted) return;
    if (reload && _error == null) {
      await _load();
    } else {
      setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final showRefresh = !widget.refreshInContent || _value == null;
    return AppPage(
      children: [
        if (widget.title case final title? when showRefresh)
          Row(
            spacing: 12,
            children: [
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  spacing: 3,
                  children: [
                    Semantics(
                      header: true,
                      child: Text(
                        tr(context, title),
                        style: Theme.of(context).textTheme.headlineLarge
                            ?.copyWith(fontSize: 20),
                      ),
                    ),
                    if (widget.description case final description?)
                      Text(
                        tr(context, description),
                        style: Theme.of(context).textTheme.bodySmall,
                      ),
                  ],
                ),
              ),
              OutlinedButton.icon(
                onPressed: _busy ? null : () => _run(() async {}),
                style: compactCockpitButtonStyle(context),
                icon: const Icon(Icons.refresh_rounded, size: 16),
                label: Text(tr(context, 'Refresh')),
              ),
            ],
          )
        else if (showRefresh)
          Align(
            alignment: AlignmentDirectional.centerEnd,
            child: OutlinedButton.icon(
              onPressed: _busy ? null : () => _run(() async {}),
              icon: const Icon(Icons.refresh_rounded, size: 16),
              label: Text(tr(context, 'Refresh')),
            ),
          ),
        if (_busy) const LinearProgressIndicator(),
        if (_error case final error?) FailureText(error),
        if (_value case final value?)
          if (widget.desktopPanel)
            Card(
              child: Padding(
                padding: const EdgeInsets.all(18),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  spacing: 14,
                  children: widget.builder(context, value, _run, _busy),
                ),
              ),
            )
          else
            ...widget.builder(context, value, _run, _busy),
      ],
    );
  }
}

class FailureText extends StatelessWidget {
  const FailureText(this.error, {super.key});
  final Object error;

  @override
  Widget build(BuildContext context) => CockpitNoticeBanner(
    message: describeFailure(context, error),
    tone: PillTone.danger,
    liveRegion: true,
  );
}

class JsonView extends StatelessWidget {
  const JsonView(this.value, {super.key});
  final Object? value;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    return DecoratedBox(
      decoration: BoxDecoration(
        color: p.cardSubtle,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: p.border),
      ),
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: SelectableText(
          prettyJson(value),
          style: const TextStyle(fontFamily: 'monospace', fontSize: 12.5),
        ),
      ),
    );
  }
}

Future<bool> confirm(
  BuildContext context,
  String title, {
  String? detail,
}) async =>
    await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(tr(context, title)),
        content: detail == null ? null : Text(tr(context, detail)),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: Text(tr(context, 'Cancel')),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(context, true),
            child: Text(tr(context, 'Continue')),
          ),
        ],
      ),
    ) ??
    false;

Future<void> showValue(
  BuildContext context,
  String title,
  String value, {
  String? commandHint,
}) => showDialog<void>(
  context: context,
  builder: (context) {
    final p = CockpitPalette.of(context);
    return AlertDialog(
      title: Text(tr(context, title)),
      content: SizedBox(
        width: 500,
        child: SingleChildScrollView(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            mainAxisSize: MainAxisSize.min,
            spacing: 12,
            children: [
              Container(
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: p.cardSubtle,
                  borderRadius: BorderRadius.circular(10),
                  border: Border.all(color: p.borderStrong),
                ),
                child: SelectableText(
                  value,
                  style: const TextStyle(fontFamily: 'monospace', fontSize: 13),
                ),
              ),
              if (commandHint != null) ...[
                Text(
                  tr(context, 'One-line join command'),
                  style: Theme.of(context).textTheme.labelMedium,
                ),
                Container(
                  padding: const EdgeInsets.all(12),
                  decoration: BoxDecoration(
                    color: p.cardSubtle,
                    borderRadius: BorderRadius.circular(10),
                    border: Border.all(color: p.border),
                  ),
                  child: SelectableText(
                    commandHint,
                    style: const TextStyle(
                      fontFamily: 'monospace',
                      fontSize: 12,
                    ),
                  ),
                ),
              ],
            ],
          ),
        ),
      ),
      actions: [
        if (commandHint != null)
          OutlinedButton.icon(
            onPressed: () async {
              await Clipboard.setData(ClipboardData(text: commandHint));
              if (!context.mounted) return;
              showNotice(context, 'Copied');
            },
            icon: const Icon(Icons.terminal_rounded, size: 16),
            label: Text(tr(context, 'Copy join command')),
          ),
        TextButton.icon(
          onPressed: () async {
            await Clipboard.setData(ClipboardData(text: value));
            if (!context.mounted) return;
            showNotice(context, 'Copied');
          },
          icon: const Icon(Icons.copy_rounded, size: 16),
          label: Text(tr(context, 'Copy')),
        ),
        FilledButton(
          onPressed: () => Navigator.pop(context),
          child: Text(tr(context, 'Close')),
        ),
      ],
    );
  },
);

void showNotice(BuildContext context, String text) {
  final messenger = ScaffoldMessenger.maybeOf(context);
  if (messenger == null) return;
  messenger
    ..hideCurrentSnackBar()
    ..showSnackBar(
      SnackBar(
        duration: const Duration(seconds: 3),
        content: Text(tr(context, text)),
      ),
    );
}

String? requiredText(BuildContext context, String? value) =>
    value == null || value.trim().isEmpty
    ? tr(context, 'This field is required.')
    : null;

String? localTimestamp(BuildContext context, Object? raw) {
  final value = raw is String ? DateTime.tryParse(raw)?.toLocal() : null;
  if (value == null) return null;
  final local = MaterialLocalizations.of(context);
  final time = local.formatTimeOfDay(
    TimeOfDay.fromDateTime(value),
    alwaysUse24HourFormat: MediaQuery.alwaysUse24HourFormatOf(context),
  );
  return '${local.formatShortDate(value)} · $time';
}
