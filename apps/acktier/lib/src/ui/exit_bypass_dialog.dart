import 'dart:io';

import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import 'theme.dart';

/// Opens a modal dialog for managing direct-bypass IP/CIDR exceptions one by
/// one (or via comma/newline paste) instead of editing a cramped comma string.
Future<List<String>?> showExitBypassDialog(
  BuildContext context, {
  required List<String> initialItems,
}) {
  return showDialog<List<String>>(
    context: context,
    builder: (context) => _ExitBypassDialog(initialItems: initialItems),
  );
}

class _ExitBypassDialog extends StatefulWidget {
  const _ExitBypassDialog({required this.initialItems});

  final List<String> initialItems;

  @override
  State<_ExitBypassDialog> createState() => _ExitBypassDialogState();
}

class _ExitBypassDialogState extends State<_ExitBypassDialog> {
  final _input = TextEditingController();
  late final List<String> _items = List<String>.from(widget.initialItems);
  String? _error;

  @override
  void dispose() {
    _input.dispose();
    super.dispose();
  }

  bool _isValidEntry(String raw) {
    final s = raw.trim();
    if (s.isEmpty) return false;
    final slash = s.indexOf('/');
    if (slash < 0) {
      return InternetAddress.tryParse(s) != null;
    }
    final ip = InternetAddress.tryParse(s.substring(0, slash));
    final prefix = int.tryParse(s.substring(slash + 1));
    if (ip == null || prefix == null) return false;
    final maxBits = ip.type == InternetAddressType.IPv6 ? 128 : 32;
    return prefix > 0 && prefix <= maxBits;
  }

  void _addEntries() {
    final tokens = _input.text
        .split(RegExp(r'[\s,;]+'))
        .map((e) => e.trim())
        .where((e) => e.isNotEmpty)
        .toList();
    if (tokens.isEmpty) return;
    final invalid = <String>[];
    var added = 0;
    for (final token in tokens) {
      if (!_isValidEntry(token)) {
        invalid.add(token);
        continue;
      }
      if (_items.any((e) => e.toLowerCase() == token.toLowerCase())) {
        continue;
      }
      _items.add(token);
      added++;
    }
    setState(() {
      if (invalid.isNotEmpty) {
        _error = '${tr(context, 'Invalid IP or CIDR')}: ${invalid.join(', ')}';
      } else if (added == 0) {
        _error = tr(context, 'Already added');
      } else {
        _error = null;
        _input.clear();
      }
    });
  }

  void _submit() {
    if (_input.text.trim().isNotEmpty) {
      _addEntries();
      if (_error != null) return;
    }
    Navigator.of(context).pop(List<String>.unmodifiable(_items));
  }

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final theme = Theme.of(context);
    return AlertDialog(
      title: Row(
        spacing: 8,
        children: [
          Icon(Icons.alt_route_rounded, size: 20, color: p.teal),
          Expanded(
            child: Text(
              tr(context, 'Direct destinations (IP/CIDR)'),
              style: theme.textTheme.titleMedium?.copyWith(
                fontWeight: FontWeight.w700,
              ),
            ),
          ),
        ],
      ),
      content: SizedBox(
        width: 480,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          spacing: 12,
          children: [
            Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              spacing: 8,
              children: [
                Expanded(
                  child: TextField(
                    controller: _input,
                    autofocus: true,
                    decoration: InputDecoration(
                      labelText: tr(
                        context,
                        'Add IP or CIDR (comma or newline separated)',
                      ),
                      hintText: '192.168.100.0/24',
                      errorText: _error,
                      isDense: true,
                    ),
                    onChanged: (_) {
                      if (_error != null) setState(() => _error = null);
                    },
                    onSubmitted: (_) => _addEntries(),
                  ),
                ),
                Padding(
                  padding: const EdgeInsets.only(top: 4),
                  child: FilledButton.tonalIcon(
                    onPressed: _addEntries,
                    icon: const Icon(Icons.add_rounded, size: 18),
                    label: Text(tr(context, 'Add')),
                  ),
                ),
              ],
            ),
            if (_items.isEmpty)
              Container(
                padding: const EdgeInsets.symmetric(
                  horizontal: 14,
                  vertical: 20,
                ),
                decoration: BoxDecoration(
                  color: theme.colorScheme.surfaceContainerLow,
                  borderRadius: BorderRadius.circular(10),
                  border: Border.all(color: theme.dividerColor),
                ),
                child: Text(
                  tr(context, 'No direct exceptions configured'),
                  textAlign: TextAlign.center,
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: theme.colorScheme.onSurfaceVariant,
                  ),
                ),
              )
            else
              ConstrainedBox(
                constraints: const BoxConstraints(maxHeight: 240),
                child: SingleChildScrollView(
                  child: Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    children: [
                      for (final item in _items)
                        InputChip(
                          label: Text(
                            item,
                            style: theme.textTheme.bodySmall?.copyWith(
                              fontFamily: 'monospace',
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                          deleteIcon: const Icon(Icons.close_rounded, size: 16),
                          onDeleted: () => setState(() => _items.remove(item)),
                        ),
                    ],
                  ),
                ),
              ),
          ],
        ),
      ),
      actions: [
        if (_items.isNotEmpty)
          TextButton(
            onPressed: () => setState(() => _items.clear()),
            child: Text(tr(context, 'Clear all')),
          ),
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: Text(tr(context, 'Cancel')),
        ),
        FilledButton(
          onPressed: _submit,
          child: Text(tr(context, 'Save & apply')),
        ),
      ],
    );
  }
}
