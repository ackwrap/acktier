import 'dart:convert';
import 'dart:io';

import 'package:file_selector/file_selector.dart';
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart' show Json;
import 'cockpit_widgets.dart';
import 'shared.dart';
import 'theme.dart';

const _jsonTypeGroup = XTypeGroup(
  label: 'JSON',
  extensions: ['json'],
  uniformTypeIdentifiers: ['public.json'],
);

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

/// Explains why one-time OS service authorization is required for desktop TUN
/// networking and offers an immediate retry button when the user cancels UAC.
Future<bool> showSystemServiceRequiredDialog(
  BuildContext context, {
  bool showExitInfo = true,
}) async {
  final retry = await showDialog<bool>(
    context: context,
    builder: (dialogContext) => AlertDialog(
      title: const CockpitPanelHeader(
        icon: Icons.admin_panel_settings_outlined,
        title: 'System service authorization required',
      ),
      content: SizedBox(
        width: 440,
        child: Text(
          tr(
            dialogContext,
            showExitInfo
                ? 'AckTier needs a one-time administrator authorization to install acktierd as a system service and create the virtual TUN network adapter. Without it, virtual LAN access, subnet routes, and exit nodes will not work. Daily use after installation requires no further prompts.'
                : 'AckTier needs one-time administrator authorization to install the system service and create the virtual adapter for virtual LAN access and subnet routes.',
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(dialogContext).pop(false),
          child: Text(tr(dialogContext, 'Later')),
        ),
        CockpitActionButton(
          label: tr(dialogContext, 'Authorize & install service'),
          icon: Icons.admin_panel_settings_outlined,
          onPressed: () => Navigator.of(dialogContext).pop(true),
        ),
      ],
    ),
  );
  return retry == true;
}

/// Confirms a daemon disruption (restart, stop, disconnect, or uninstall) when
/// a global exit node is active so the operator does not accidentally leak
/// direct traffic outside the exit tunnel.
Future<bool> showActiveExitDisruptionDialog(
  BuildContext context,
  String exitNode, {
  required String title,
  required String confirmLabel,
  IconData icon = Icons.warning_amber_rounded,
}) async {
  final p = CockpitPalette.of(context);
  final confirmed = await showDialog<bool>(
    context: context,
    builder: (dialogContext) => AlertDialog(
      title: CockpitPanelHeader(icon: icon, title: title),
      content: SizedBox(
        width: 440,
        child: Text(
          '${tr(dialogContext, 'Global exit node is currently active')} ($exitNode). '
          '${tr(dialogContext, 'This action removes system exit routes and may leak direct traffic outside the tunnel. Continue?')}',
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(dialogContext).pop(false),
          child: Text(tr(dialogContext, 'Cancel')),
        ),
        FilledButton.icon(
          onPressed: () => Navigator.of(dialogContext).pop(true),
          style: FilledButton.styleFrom(
            backgroundColor: p.warn,
            foregroundColor: Colors.white,
          ),
          icon: Icon(icon, size: 15),
          label: Text(tr(dialogContext, confirmLabel)),
        ),
      ],
    ),
  );
  return confirmed == true;
}

/// Confirms a daemon restart when a global exit node is active.
Future<bool> showActiveExitRestartDialog(
  BuildContext context,
  String exitNode,
) => showActiveExitDisruptionDialog(
  context,
  exitNode,
  title: 'Restart while exit node is active?',
  confirmLabel: 'Restart anyway',
  icon: Icons.restart_alt_rounded,
);
