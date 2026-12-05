import 'dart:async';

import 'package:file_selector/file_selector.dart';
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:nativeapi_flutter/nativeapi_flutter.dart' as native;

import '../l10n.dart';
import '../services/enrollment_trust.dart';
import '../services/invite_bundle.dart';
import 'cockpit_widgets.dart';
import 'shared.dart';
import 'theme.dart';

class LocalNodeTrustFileOption extends StatefulWidget {
  const LocalNodeTrustFileOption({
    super.key,
    required this.executable,
    required this.store,
  });

  final String executable;
  final EnrollmentTrustStore store;

  @override
  State<LocalNodeTrustFileOption> createState() =>
      _LocalNodeTrustFileOptionState();
}

class _LocalNodeTrustFileOptionState extends State<LocalNodeTrustFileOption> {
  late final bool _canDrop = _supportsDrop();
  bool _dragging = false;
  bool _choosing = false;
  String? _inputError;

  bool get _busy => _choosing || widget.store.busy;

  bool _supportsDrop() {
    try {
      return native.DropRegion.isSupported;
    } on Object {
      return false;
    }
  }

  void _setDragging(bool dragging) {
    if (mounted && _dragging != dragging) {
      setState(() => _dragging = dragging);
    }
  }

  void _drop(native.DropRegionDropDetails details) {
    _setDragging(false);
    if (!mounted || _busy) return;
    final paths = details.filePaths;
    setState(() {
      _inputError = paths.length == 1 ? null : 'Drop one trust.json file.';
    });
    if (paths.length == 1) {
      unawaited(widget.store.importFile(widget.executable, paths.single));
    }
  }

  Future<void> _choose() async {
    if (_busy) return;
    setState(() {
      _choosing = true;
      _inputError = null;
    });
    try {
      final file = await openFile(
        acceptedTypeGroups: const [
          XTypeGroup(
            label: 'JSON',
            extensions: ['json'],
            uniformTypeIdentifiers: ['public.json'],
          ),
        ],
      );
      if (file != null && mounted) {
        await widget.store.importFile(widget.executable, file.path);
      }
    } on Object {
      if (mounted) {
        setState(() => _inputError = 'Could not open the file picker.');
      }
    } finally {
      if (mounted) setState(() => _choosing = false);
    }
  }

  Future<void> _pasteTrust() async {
    if (_busy) return;
    setState(() => _inputError = null);
    final clip = await Clipboard.getData(Clipboard.kTextPlain);
    final raw = clip?.text?.trim() ?? '';
    if (!mounted) return;
    if (raw.isEmpty) {
      setState(() => _inputError = 'Clipboard is empty.');
      return;
    }
    final parsed = parseSmartJoinInput(raw);
    await widget.store.importText(widget.executable, parsed.trustJson ?? raw);
  }

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: widget.store,
    builder: (context, _) {
      final store = widget.store;
      final theme = Theme.of(context);
      final palette = CockpitPalette.of(context);
      final imported = store.document != null;
      final keyFp = shortKeyFingerprint(store.publicKey);
      final minVer = store.minimumVersion;
      final content = CockpitInsetBox(
        tone: _dragging ? PillTone.ok : PillTone.neutral,
        borderColor: _dragging ? palette.teal : null,
        padding: const EdgeInsets.all(12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          spacing: 8,
          children: [
            Wrap(
              alignment: WrapAlignment.spaceBetween,
              crossAxisAlignment: WrapCrossAlignment.center,
              spacing: 8,
              runSpacing: 4,
              children: [
                Tooltip(
                  message: tr(
                    context,
                    'Get trust.json from the trusted signing node, or download it from the managed center’s Security page.',
                  ),
                  child: Text(
                    tr(
                      context,
                      'Trust file for requests without bundled trust',
                    ),
                    style: theme.textTheme.titleSmall,
                  ),
                ),
                if (imported)
                  CockpitStatusPill(
                    label: minVer != null ? '$keyFp · v$minVer' : keyFp,
                    tone: PillTone.ok,
                    dot: true,
                    compact: true,
                  ),
              ],
            ),
            Text(
              tr(context, switch ((imported, _canDrop)) {
                (true, true) =>
                  'Trust file saved. Drop another file to replace it.',
                (true, false) => 'Trust file saved.',
                (false, true) => 'Drop trust.json here or choose a file.',
                (false, false) => 'Choose a trust.json file.',
              }),
              style: theme.textTheme.bodySmall,
            ),
            if (store.busy) const LinearProgressIndicator(),
            ButtonRow(
              children: [
                OutlinedButton.icon(
                  onPressed: _busy ? null : _choose,
                  style: compactCockpitButtonStyle(context),
                  icon: const Icon(Icons.file_open_outlined, size: 15),
                  label: Text(tr(context, 'Choose trust.json')),
                ),
                OutlinedButton.icon(
                  onPressed: _busy ? null : _pasteTrust,
                  style: compactCockpitButtonStyle(context),
                  icon: const Icon(Icons.content_paste_rounded, size: 15),
                  label: Text(tr(context, 'Paste trust.json')),
                ),
                if (imported)
                  TextButton(
                    onPressed: _busy ? null : store.forget,
                    style: compactCockpitButtonStyle(context),
                    child: Text(tr(context, 'Remove saved file')),
                  ),
              ],
            ),
            if (_inputError case final error?)
              CockpitNoticeBanner(
                message: tr(context, error),
                tone: PillTone.danger,
              )
            else if (store.error case final error?)
              FailureText(error),
          ],
        ),
      );
      if (!_canDrop) return content;
      return native.DropRegion(
        onDragEntered: (_) => _setDragging(!_busy),
        onDragExited: () => _setDragging(false),
        onDropped: _drop,
        child: content,
      );
    },
  );
}
