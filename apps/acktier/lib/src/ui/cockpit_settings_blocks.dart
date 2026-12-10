import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart' show Json;
import '../services/local_node.dart' show TrustedNodeIdentity;
import 'cockpit_controls.dart';
import 'cockpit_widgets.dart';
import 'shared.dart';
import 'theme.dart';

/// Shared appearance (theme + language) settings block reused across Config,
/// Mobile preferences, and Center settings dialogs.
class CockpitPreferencesSection extends StatelessWidget {
  const CockpitPreferencesSection({
    super.key,
    this.showHeader = true,
    this.compactToggle = true,
    this.onLanguageChanged,
  });

  final bool showHeader;
  final bool compactToggle;
  final ValueChanged<String>? onLanguageChanged;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final theme = Theme.of(context);
    final appearance = AppAppearance.maybeOf(context);
    final isZh = Localizations.localeOf(context).languageCode == 'zh';

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      mainAxisSize: MainAxisSize.min,
      spacing: 10,
      children: [
        if (showHeader)
          const CockpitPanelHeader(
            icon: Icons.tune_rounded,
            title: 'Interface preferences',
          ),
        Wrap(
          alignment: WrapAlignment.spaceBetween,
          crossAxisAlignment: WrapCrossAlignment.center,
          spacing: 10,
          runSpacing: 8,
          children: [
            Text(
              tr(context, 'Appearance'),
              style: theme.textTheme.bodyMedium?.copyWith(color: p.muted),
            ),
            CockpitThemeToggle(compact: compactToggle),
          ],
        ),
        if (appearance != null)
          Wrap(
            alignment: WrapAlignment.spaceBetween,
            crossAxisAlignment: WrapCrossAlignment.center,
            spacing: 10,
            runSpacing: 8,
            children: [
              Text(
                tr(context, 'Language'),
                style: theme.textTheme.bodyMedium?.copyWith(color: p.muted),
              ),
              CockpitSegmentedBar<bool>(
                compact: true,
                selected: isZh,
                options: const [
                  (value: true, label: '简体中文'),
                  (value: false, label: 'English'),
                ],
                onSelected: (wantZh) {
                  if (wantZh == isZh) return;
                  final code = wantZh ? 'zh' : 'en';
                  appearance.setLocale(Locale(code));
                  onLanguageChanged?.call(code);
                },
              ),
            ],
          ),
        ?AppUpdatePreferences.of(context),
      ],
    );
  }
}

/// Shared Network Ownership section reused across Desktop Config and Mobile Config.
class CockpitOwnershipSection extends StatelessWidget {
  const CockpitOwnershipSection({
    super.key,
    required this.signing,
    required this.busy,
    this.failure,
    this.trustJson,
    this.showHeaderSubtitle = false,
    this.primaryPairAction = false,
    this.onPairOrManage,
    this.onFinishLocalSetup,
    this.onOpenCenterAdmin,
    this.trustedDirController,
    this.trustedDirHint,
    this.onDetectTrustedDir,
  });

  final TrustedNodeIdentity? signing;
  final bool busy;
  final Object? failure;
  final String? trustJson;
  final bool showHeaderSubtitle;
  final bool primaryPairAction;
  final VoidCallback? onPairOrManage;
  final VoidCallback? onFinishLocalSetup;
  final VoidCallback? onOpenCenterAdmin;
  final TextEditingController? trustedDirController;
  final String? trustedDirHint;
  final ValueChanged<String>? onDetectTrustedDir;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final theme = Theme.of(context);
    final signedCenter = signing?.centerUrl;
    final statusBadge = CockpitStatusPill(
      label: tr(
        context,
        signing == null
            ? 'Standard node'
            : (signedCenter == null ? 'Trusted signer found' : 'Network owner'),
      ),
      tone: signedCenter != null ? PillTone.ok : PillTone.neutral,
      dot: signedCenter != null,
      compact: true,
    );
    final primaryLabel = tr(
      context,
      signing == null
          ? 'Pair this node'
          : (signedCenter == null ? 'Connect signing center' : 'Manage network'),
    );

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      mainAxisSize: MainAxisSize.min,
      spacing: 11,
      children: [
        if (showHeaderSubtitle)
          CockpitPanelHeader(
            icon: Icons.verified_user_outlined,
            title: 'Network ownership',
            subtitle: signing == null
                ? 'Pair this device only if it will sign policy for the network.'
                : 'Manage device access and network policy from this device.',
            trailing: statusBadge,
          )
        else
          Wrap(
            alignment: WrapAlignment.spaceBetween,
            crossAxisAlignment: WrapCrossAlignment.center,
            spacing: 8,
            runSpacing: 6,
            children: [
              Text(
                tr(context, 'Network ownership'),
                style: theme.textTheme.titleSmall,
              ),
              statusBadge,
            ],
          ),
        if (signedCenter != null)
          CockpitInsetBox(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 9),
            child: CockpitMetaRow(
              label: 'Signing center',
              value: signedCenter,
              monospace: true,
              copyable: true,
            ),
          )
        else if (!showHeaderSubtitle)
          Text(
            tr(
              context,
              signing == null
                  ? 'Pair this device only if it will sign policy for the network.'
                  : 'Reconnect using the existing signing key.',
            ),
            style: theme.textTheme.bodySmall?.copyWith(color: p.muted),
          ),
        if (failure case final error?) FailureText(error),
        ButtonRow(
          children: [
            if (onPairOrManage != null)
              if (primaryPairAction)
                CockpitActionButton(
                  label: primaryLabel,
                  icon: Icons.verified_user_outlined,
                  onPressed: busy ? null : onPairOrManage,
                )
              else
                OutlinedButton.icon(
                  onPressed: busy ? null : onPairOrManage,
                  icon: const Icon(Icons.verified_user_outlined, size: 16),
                  label: Text(primaryLabel),
                ),
            if (onFinishLocalSetup != null)
              OutlinedButton.icon(
                onPressed: busy ? null : onFinishLocalSetup,
                icon: const Icon(Icons.link_rounded, size: 16),
                label: Text(tr(context, 'Finish local setup')),
              ),
            if (trustJson != null && trustJson!.trim().isNotEmpty)
              OutlinedButton.icon(
                onPressed: () async {
                  await Clipboard.setData(ClipboardData(text: trustJson!));
                  if (context.mounted) showNotice(context, 'Copied trust.json');
                },
                icon: const Icon(Icons.copy_rounded, size: 16),
                label: Text(tr(context, 'Copy trust.json')),
              ),
            if (onOpenCenterAdmin != null)
              OutlinedButton.icon(
                onPressed: onOpenCenterAdmin,
                icon: const Icon(
                  Icons.admin_panel_settings_outlined,
                  size: 16,
                ),
                label: Text(tr(context, 'Center administration')),
              ),
          ],
        ),
        if (trustedDirController != null && onDetectTrustedDir != null)
          Theme(
            data: theme.copyWith(dividerColor: Colors.transparent),
            child: ExpansionTile(
              tilePadding: EdgeInsets.zero,
              childrenPadding: const EdgeInsets.only(top: 6),
              title: Text(
                tr(context, 'Advanced options'),
                style: theme.textTheme.labelLarge?.copyWith(color: p.muted),
              ),
              children: [
                CockpitField(
                  controller: trustedDirController,
                  label: tr(
                    context,
                    'Trusted signing directory (absolute path)',
                  ),
                  hint: trustedDirHint,
                  monospace: true,
                ),
                const SizedBox(height: 10),
                Align(
                  alignment: AlignmentDirectional.centerStart,
                  child: OutlinedButton.icon(
                    onPressed: busy
                        ? null
                        : () => onDetectTrustedDir!(
                            trustedDirController!.text.trim(),
                          ),
                    icon: const Icon(Icons.search_rounded, size: 16),
                    label: Text(tr(context, 'Detect trusted node')),
                  ),
                ),
              ],
            ),
          ),
      ],
    );
  }
}

/// Shared peer path classifier across Desktop Peers, Overview, and Mobile Peers.
String peerPathKind(Json peer) {
  if (peer['online'] != true) return 'offline';
  final path = '${peer['activePath'] ?? ''}';
  if (path.startsWith('direct')) return 'direct';
  if (path == 'peer-relay') return 'mesh';
  return path == 'relay' ? 'relay' : 'idle';
}

/// Shared case-insensitive peer search predicate across desktop & mobile tables.
bool matchesPeerSearch(Json peer, String rawQuery) {
  final q = rawQuery.trim().toLowerCase();
  if (q.isEmpty) return true;
  final hay =
      '${peer['name'] ?? ''} ${peer['hostname'] ?? ''} ${peer['ipv4'] ?? ''} ${peer['ipv6'] ?? ''} ${peer['activePath'] ?? ''} ${peer['directAddr'] ?? ''} ${peer['meshHops'] ?? ''}'
          .toLowerCase();
  return hay.contains(q);
}
