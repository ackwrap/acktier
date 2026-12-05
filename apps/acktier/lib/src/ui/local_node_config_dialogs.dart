import 'dart:convert';
import 'dart:io';

import 'package:file_selector/file_selector.dart';
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart' show Json;
import '../services/enrollment_trust.dart';
import 'cockpit_widgets.dart';
import 'shared.dart';
import 'theme.dart';

const _jsonTypeGroup = XTypeGroup(
  label: 'JSON',
  extensions: ['json'],
  uniformTypeIdentifiers: ['public.json'],
);

/// Modal dialog matching OpenWrt's "Owner trust" workflow: inspect the pinned
/// owner root key, choose a `trust.json` file, or paste its JSON directly.
Future<void> showOwnerTrustDialog(
  BuildContext context, {
  required String executable,
  required EnrollmentTrustStore store,
}) => showDialog<void>(
  context: context,
  builder: (_) => _OwnerTrustDialog(executable: executable, store: store),
);

class _OwnerTrustDialog extends StatefulWidget {
  const _OwnerTrustDialog({required this.executable, required this.store});

  final String executable;
  final EnrollmentTrustStore store;

  @override
  State<_OwnerTrustDialog> createState() => _OwnerTrustDialogState();
}

class _OwnerTrustDialogState extends State<_OwnerTrustDialog> {
  late final _ctrl = TextEditingController(text: widget.store.document ?? '');
  bool _saving = false;
  String? _error;

  @override
  void dispose() {
    _ctrl.dispose();
    super.dispose();
  }

  Future<void> _pickFile() async {
    if (_saving) return;
    setState(() => _error = null);
    try {
      final file = await openFile(acceptedTypeGroups: const [_jsonTypeGroup]);
      if (file == null || !mounted) return;
      final content = await file.readAsString();
      if (!mounted) return;
      setState(() => _ctrl.text = content.trim());
    } on Object {
      if (mounted) setState(() => _error = 'Could not open the file picker.');
    }
  }

  Future<void> _save() async {
    final text = _ctrl.text.trim();
    if (text.isEmpty) {
      setState(() => _error = 'This field is required.');
      return;
    }
    setState(() {
      _saving = true;
      _error = null;
    });
    await widget.store.importText(widget.executable, text);
    if (!mounted) return;
    if (widget.store.error case final err?) {
      setState(() {
        _saving = false;
        _error = describeFailure(context, err);
      });
      return;
    }
    showNotice(context, 'Owner trust saved');
    Navigator.of(context).pop();
  }

  Future<void> _forget() async {
    setState(() {
      _saving = true;
      _error = null;
    });
    await widget.store.forget();
    if (!mounted) return;
    if (widget.store.error case final err?) {
      setState(() {
        _saving = false;
        _error = describeFailure(context, err);
      });
      return;
    }
    showNotice(context, 'Owner trust cleared');
    Navigator.of(context).pop();
  }

  @override
  Widget build(BuildContext context) {
    final hasSaved = widget.store.document != null;
    return AlertDialog(
      title: const CockpitPanelHeader(
        icon: Icons.verified_outlined,
        title: 'Owner trust',
        subtitle:
            'Paste or choose trust.json from the network owner to verify signed policy snapshots.',
      ),
      scrollable: true,
      content: SizedBox(
        width: 480,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          spacing: 12,
          children: [
            if (_saving) const LinearProgressIndicator(),
            if (_error case final msg?)
              CockpitNoticeBanner(tone: PillTone.danger, message: tr(context, msg)),
            if (widget.store.publicKey case final key?)
              CockpitInsetBox(
                padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 9),
                child: CockpitMetaRow(
                  label: 'Pinned owner key',
                  value: widget.store.minimumVersion != null
                      ? '$key · v${widget.store.minimumVersion}+'
                      : key,
                  monospace: true,
                  copyable: true,
                ),
              ),
            CockpitField(
              controller: _ctrl,
              readOnly: _saving,
              monospace: true,
              autocorrect: false,
              enableSuggestions: false,
              minLines: 5,
              maxLines: 10,
              label: tr(context, 'trust.json content'),
              hint: '{"publicKey":"...","minimumVersion":1}',
            ),
            Row(
              spacing: 8,
              children: [
                OutlinedButton.icon(
                  onPressed: _saving ? null : _pickFile,
                  style: compactCockpitButtonStyle(context),
                  icon: const Icon(Icons.folder_open_rounded, size: 15),
                  label: Text(tr(context, 'Choose trust.json')),
                ),
                if (hasSaved)
                  TextButton(
                    onPressed: _saving ? null : _forget,
                    style: compactCockpitButtonStyle(context),
                    child: Text(tr(context, 'Clear saved trust')),
                  ),
              ],
            ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: _saving ? null : () => Navigator.of(context).pop(),
          child: Text(tr(context, 'Cancel')),
        ),
        CockpitActionButton(
          label: tr(context, 'Save trust.json'),
          icon: Icons.check_rounded,
          onPressed: _saving ? null : _save,
        ),
      ],
    );
  }
}

/// Exports the current desktop configuration as a JSON file, falling back to a
/// copyable preview dialog if the native save dialog is unavailable.
Future<void> exportDesktopConfigJson(
  BuildContext context,
  Json payload,
) async {
  final pretty = const JsonEncoder.withIndent('  ').convert(payload);
  try {
    final location = await getSaveLocation(
      suggestedName: 'acktier-desktop-config.json',
      acceptedTypeGroups: const [_jsonTypeGroup],
    );
    if (location == null) return;
    await File(location.path).writeAsString('$pretty\n', flush: true);
    if (context.mounted) showNotice(context, 'Configuration exported');
    return;
  } on Object {
    // Fall back to copyable preview dialog below.
  }
  if (!context.mounted) return;
  await showDialog<void>(
    context: context,
    builder: (dialogContext) => AlertDialog(
      title: const CockpitPanelHeader(
        icon: Icons.download_rounded,
        title: 'Export config JSON',
      ),
      scrollable: true,
      content: SizedBox(
        width: 480,
        child: CockpitInsetBox(
          child: SelectableText(
            pretty,
            style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(dialogContext).pop(),
          child: Text(tr(dialogContext, 'Close')),
        ),
        CockpitActionButton(
          label: tr(dialogContext, 'Copy JSON'),
          icon: Icons.copy_rounded,
          onPressed: () async {
            await Clipboard.setData(ClipboardData(text: pretty));
            if (dialogContext.mounted) {
              showNotice(dialogContext, 'Copied');
              Navigator.of(dialogContext).pop();
            }
          },
        ),
      ],
    ),
  );
}

/// Imports a previously exported desktop configuration JSON via the native file
/// picker, returning the decoded JSON map or `null` if cancelled.
Future<Json?> importDesktopConfigJson(BuildContext context) async {
  try {
    final file = await openFile(acceptedTypeGroups: const [_jsonTypeGroup]);
    if (file == null) return null;
    final decoded = jsonDecode(await file.readAsString());
    if (decoded is! Json) {
      if (context.mounted) showNotice(context, 'Enter a JSON object.');
      return null;
    }
    return decoded;
  } on FormatException {
    if (context.mounted) showNotice(context, 'Enter a JSON object.');
    return null;
  } on Object {
    if (context.mounted) showNotice(context, 'Could not open the file picker.');
    return null;
  }
}

/// Confirmation dialog matching OpenWrt's danger action for clearing local mesh
/// enrollment and trusted-node signing state.
Future<bool> showDeleteEnrollmentDialog(BuildContext context) async {
  final p = CockpitPalette.of(context);
  final confirmed = await showDialog<bool>(
    context: context,
    builder: (dialogContext) => AlertDialog(
      title: const CockpitPanelHeader(
        icon: Icons.delete_forever_outlined,
        title: 'Delete local mesh config',
        subtitle:
            'Stops the local AckTier daemon and removes saved enrollment and trusted-node signing files from this device.',
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(dialogContext).pop(false),
          child: Text(tr(dialogContext, 'Cancel')),
        ),
        FilledButton.icon(
          onPressed: () => Navigator.of(dialogContext).pop(true),
          style: FilledButton.styleFrom(
            backgroundColor: p.danger,
            foregroundColor: Colors.white,
          ),
          icon: const Icon(Icons.delete_outline_rounded, size: 15),
          label: Text(tr(dialogContext, 'Confirm delete')),
        ),
      ],
    ),
  );
  return confirmed == true;
}
