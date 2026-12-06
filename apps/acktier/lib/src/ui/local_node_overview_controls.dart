part of 'local_node_overview.dart';

class _ExitOrStartCard {
  const _ExitOrStartCard({
    required this.apiUrl,
    required this.selectedExit,
    required this.candidates,
    required this.allowLan,
    this.blockDirectBypass = false,
    required this.exitBypass,
    required this.transportStatus,
    required this.busy,
    required this.onExitChanged,
    required this.onAllowLanChanged,
    this.onBlockDirectBypassChanged,
    required this.onApplyExit,
    this.onManageBypass,
    required this.onStartDaemon,
    this.requiresServiceInstall = false,
    this.onInstallSystemService,
    required this.onRetry,
    this.onOpenConfig,
    this.onOpenPolicy,
  });

  final String apiUrl;
  final String selectedExit;
  final List<({String value, String label})> candidates;
  final bool allowLan;
  final bool blockDirectBypass;
  final TextEditingController exitBypass;
  final Json? transportStatus;
  final bool busy;
  final ValueChanged<String> onExitChanged;
  final ValueChanged<bool> onAllowLanChanged;
  final ValueChanged<bool>? onBlockDirectBypassChanged;
  final VoidCallback? onApplyExit;
  final VoidCallback? onManageBypass;
  final VoidCallback? onStartDaemon;
  final bool requiresServiceInstall;
  final VoidCallback? onInstallSystemService;
  final VoidCallback onRetry;
  final VoidCallback? onOpenConfig;
  final VoidCallback? onOpenPolicy;

  Widget _bypassField(BuildContext context) {
    final items = splitCsvTokens(exitBypass.text);
    final p = CockpitPalette.of(context);
    final theme = Theme.of(context);
    final preview = items.isEmpty
        ? tr(context, 'No direct exceptions configured')
        : items.length <= 2
        ? items.join(', ')
        : '${items.take(2).join(', ')} +${items.length - 2}';
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: 4,
      children: [
        Text(
          tr(context, 'Direct destinations (IP/CIDR)'),
          style: theme.textTheme.labelSmall?.copyWith(
            color: theme.colorScheme.onSurfaceVariant,
          ),
        ),
        InkWell(
          borderRadius: BorderRadius.circular(10),
          onTap: busy ? null : onManageBypass,
          child: Container(
            height: 40,
            padding: const EdgeInsets.symmetric(horizontal: 12),
            decoration: BoxDecoration(
              color: theme.colorScheme.surfaceContainerLow,
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: theme.dividerColor),
            ),
            child: Row(
              spacing: 8,
              children: [
                Expanded(
                  child: Text(
                    preview,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: theme.textTheme.bodySmall?.copyWith(
                      fontFamily: items.isEmpty ? null : 'monospace',
                      color: items.isEmpty
                          ? theme.colorScheme.onSurfaceVariant
                          : theme.colorScheme.onSurface,
                    ),
                  ),
                ),
                if (items.isNotEmpty)
                  CockpitStatusPill(
                    label: '${items.length}',
                    tone: PillTone.info,
                    compact: true,
                  ),
                Icon(Icons.tune_rounded, size: 14, color: p.teal),
                Text(
                  tr(context, 'Edit'),
                  maxLines: 1,
                  style: theme.textTheme.labelSmall?.copyWith(
                    color: p.teal,
                    fontWeight: FontWeight.w700,
                  ),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }

  Widget _selector(BuildContext context, {String? label}) =>
      CockpitSelectField<String>(
        fieldKey: ValueKey(selectedExit),
        label: label,
        value: candidates.any((item) => item.value == selectedExit)
            ? selectedExit
            : '',
        items: [
          for (final item in candidates)
            DropdownMenuItem(
              value: item.value,
              child: Text(
                tr(context, item.label),
                overflow: TextOverflow.ellipsis,
              ),
            ),
        ],
        onChanged: busy ? null : (value) => onExitChanged(value ?? ''),
      );

  Widget buildPanel(
    BuildContext context, {
    required bool sideBySide,
    Widget? exitLink,
  }) {
    final p = CockpitPalette.of(context);
    final style = Theme.of(context).textTheme.bodySmall;
    final twoCol =
        sideBySide && MediaQuery.textScalerOf(context).scale(12) <= 14.4;
    final lan = InkWell(
      borderRadius: BorderRadius.circular(6),
      onTap: busy ? null : () => onAllowLanChanged(!allowLan),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Checkbox(
            value: allowLan,
            materialTapTargetSize: MaterialTapTargetSize.shrinkWrap,
            visualDensity: VisualDensity.compact,
            onChanged: busy
                ? null
                : (value) => onAllowLanChanged(value == true),
          ),
          Flexible(
            child: Padding(
              padding: const EdgeInsets.only(right: 6),
              child: Text(
                tr(context, 'Allow local LAN'),
                style: style,
                overflow: TextOverflow.ellipsis,
              ),
            ),
          ),
        ],
      ),
    );
    final strictBypass = onBlockDirectBypassChanged == null
        ? null
        : InkWell(
            borderRadius: BorderRadius.circular(6),
            onTap: busy
                ? null
                : () => onBlockDirectBypassChanged!(!blockDirectBypass),
            child: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                Checkbox(
                  value: blockDirectBypass,
                  materialTapTargetSize: MaterialTapTargetSize.shrinkWrap,
                  visualDensity: VisualDensity.compact,
                  onChanged: busy
                      ? null
                      : (value) =>
                            onBlockDirectBypassChanged!(value == true),
                ),
                Flexible(
                  child: Padding(
                    padding: const EdgeInsets.only(right: 6),
                    child: Text(
                      tr(context, 'Block direct bypass'),
                      style: style,
                      overflow: TextOverflow.ellipsis,
                    ),
                  ),
                ),
              ],
            ),
          );
    final apply = CockpitActionButton(
      label: tr(context, 'Apply'),
      compact: true,
      onPressed: busy ? null : onApplyExit,
    );
    final activeExit = '${transportStatus?['exitNode'] ?? ''}'.trim();
    final exitWarning = '${transportStatus?['exitNodeWarning'] ?? ''}'.trim();
    final missingSystemRoutes =
        activeExit.isNotEmpty && transportStatus?['exitSystemRoutes'] == false;
    final needsSystemTun = missingSystemRoutes && transportStatus?['systemTUN'] == false;
    final routeNotice = exitWarning.isNotEmpty
        ? tr(context, exitWarning)
        : needsSystemTun
        ? tr(
            context,
            'Exit node is selected, but acktierd is running in memory TUN mode and cannot route system traffic. Install and start the system service in Config.',
          )
        : missingSystemRoutes
        ? tr(context, 'System traffic is not using the selected exit.')
        : '';
    final showPolicyShortcut =
        exitWarning.contains('ACL') && onOpenPolicy != null;
    final showInstallShortcut =
        exitWarning.isEmpty && needsSystemTun && onInstallSystemService != null;
    final showConfigShortcut =
        exitWarning.isEmpty &&
        needsSystemTun &&
        onInstallSystemService == null &&
        onOpenConfig != null;
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          spacing: 10,
          children: [
            Row(
              spacing: 8,
              children: [
                Container(
                  width: 26,
                  height: 26,
                  decoration: BoxDecoration(
                    color: p.teal.withValues(alpha: .12),
                    borderRadius: BorderRadius.circular(7),
                  ),
                  child: Icon(Icons.alt_route_rounded, size: 15, color: p.teal),
                ),
                Expanded(
                  child: Text(
                    tr(context, 'Global exit & link settings'),
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: Theme.of(context).textTheme.titleSmall,
                  ),
                ),
              ],
            ),
            if (routeNotice.isNotEmpty) ...[
              CockpitNoticeBanner(tone: PillTone.warn, message: routeNotice),
              if (showPolicyShortcut || showInstallShortcut || showConfigShortcut)
                Align(
                  alignment: Alignment.centerLeft,
                  child: OutlinedButton.icon(
                    onPressed: showPolicyShortcut
                        ? onOpenPolicy
                        : showInstallShortcut
                        ? (busy ? null : onInstallSystemService)
                        : onOpenConfig,
                    style: compactCockpitButtonStyle(context),
                    icon: Icon(
                      showPolicyShortcut
                          ? Icons.policy_outlined
                          : showInstallShortcut
                          ? Icons.admin_panel_settings_outlined
                          : Icons.tune_rounded,
                      size: 15,
                    ),
                    label: Text(
                      tr(
                        context,
                        showPolicyShortcut
                            ? 'Open Policy'
                            : showInstallShortcut
                            ? 'Install system service'
                            : 'Open Config',
                      ),
                    ),
                  ),
                ),
            ],
            if (onApplyExit != null) ...[
              if (twoCol)
                Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  spacing: 8,
                  children: [
                    Expanded(
                      child: _selector(
                        context,
                        label: tr(context, 'Global exit node'),
                      ),
                    ),
                    Expanded(child: _bypassField(context)),
                  ],
                )
              else
                Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  spacing: 8,
                  children: [
                    _selector(context, label: tr(context, 'Global exit node')),
                    _bypassField(context),
                  ],
                ),
              Row(
                crossAxisAlignment: CrossAxisAlignment.center,
                spacing: 8,
                children: [
                  Expanded(
                    child: Wrap(
                      spacing: 8,
                      runSpacing: 4,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: [lan, ?strictBypass],
                    ),
                  ),
                  apply,
                ],
              ),
            ],
            ?exitLink,
          ],
        ),
      ),
    );
  }

  Widget buildMemoryTunBanner(BuildContext context) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
        child: Wrap(
          alignment: WrapAlignment.spaceBetween,
          crossAxisAlignment: WrapCrossAlignment.center,
          spacing: 12,
          runSpacing: 8,
          children: [
            ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 720),
              child: CockpitNoticeBanner(
                tone: PillTone.warn,
                message: tr(
                  context,
                  'acktierd is running in memory TUN mode without a system virtual adapter. Install the system service once to enable virtual LAN access, subnet routes, and exit nodes.',
                ),
              ),
            ),
            CockpitActionButton(
              label: tr(context, 'Install system service'),
              icon: Icons.admin_panel_settings_outlined,
              compact: true,
              onPressed: busy ? null : onInstallSystemService,
            ),
          ],
        ),
      ),
    );
  }

  Widget buildOffline(BuildContext context) {
    final p = CockpitPalette.of(context);
    return Card(
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          spacing: 8,
          children: [
            Wrap(
              alignment: WrapAlignment.spaceBetween,
              crossAxisAlignment: WrapCrossAlignment.center,
              spacing: 12,
              runSpacing: 8,
              children: [
                Wrap(
                  spacing: 10,
                  runSpacing: 6,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    CockpitStatusPill(
                      label: tr(context, 'Offline'),
                      tone: PillTone.warn,
                      dot: true,
                      compact: true,
                    ),
                    Text(
                      tr(context, 'Local node daemon not running'),
                      style: Theme.of(context).textTheme.titleSmall,
                    ),
                    Text(
                      apiUrl,
                      style: Theme.of(context).textTheme.bodySmall?.copyWith(
                        fontFamily: 'monospace',
                        color: p.muted,
                      ),
                    ),
                  ],
                ),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    CockpitActionButton(
                      label: tr(
                        context,
                        requiresServiceInstall
                            ? 'Install service & start'
                            : 'Start local daemon',
                      ),
                      icon: requiresServiceInstall
                          ? Icons.admin_panel_settings_outlined
                          : Icons.play_arrow_rounded,
                      compact: true,
                      onPressed: busy ? null : onStartDaemon,
                    ),
                    OutlinedButton.icon(
                      onPressed: busy ? null : onRetry,
                      style: compactCockpitButtonStyle(context),
                      icon: const Icon(Icons.refresh_rounded, size: 15),
                      label: Text(tr(context, 'Retry connection')),
                    ),
                  ],
                ),
              ],
            ),
            if (requiresServiceInstall)
              Text(
                tr(
                  context,
                  'Requires one-time administrator authorization to create the system TUN virtual adapter.',
                ),
                style: Theme.of(
                  context,
                ).textTheme.bodySmall?.copyWith(color: p.muted),
              ),
          ],
        ),
      ),
    );
  }
}
