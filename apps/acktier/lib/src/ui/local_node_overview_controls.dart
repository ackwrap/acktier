part of 'local_node_overview.dart';

class _ExitOrStartCard {
  const _ExitOrStartCard({
    required this.apiUrl,
    required this.selectedExit,
    this.internetSelector,
    required this.candidates,
    required this.allowLan,
    this.blockL2Outbound = false,
    this.exitProtection = ExitProtectionLevel.off,
    this.exitProtectionRevision = 0,
    this.canArmStrictProtection = false,
    this.selfIsExitNode = false,
    this.recoveryOnly = false,
    required this.exitBypass,
    required this.transportStatus,
    required this.busy,
    required this.onExitChanged,
    required this.onAllowLanChanged,
    this.onBlockL2OutboundChanged,
    this.onExitProtectionChanged,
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
  final Widget? internetSelector;
  final List<({String value, String label})> candidates;
  final bool allowLan;
  final bool blockL2Outbound;
  final ExitProtectionLevel exitProtection;
  final int exitProtectionRevision;
  final bool canArmStrictProtection;
  final bool selfIsExitNode;
  final bool recoveryOnly;
  final ExitBypassSettings exitBypass;
  final Json? transportStatus;
  final bool busy;
  final ValueChanged<String> onExitChanged;
  final ValueChanged<bool> onAllowLanChanged;
  final ValueChanged<bool>? onBlockL2OutboundChanged;
  final ValueChanged<ExitProtectionLevel>? onExitProtectionChanged;
  final VoidCallback? onApplyExit;
  final VoidCallback? onManageBypass;
  final VoidCallback? onStartDaemon;
  final bool requiresServiceInstall;
  final VoidCallback? onInstallSystemService;
  final VoidCallback onRetry;
  final VoidCallback? onOpenConfig;
  final VoidCallback? onOpenPolicy;

  Widget _bypassField(BuildContext context) {
    final p = CockpitPalette.of(context);
    final theme = Theme.of(context);
    final preview = formatExitBypassPreview(context, exitBypass);
    final ruleCount = exitBypass.totalRuleCount;
    final hasAny = !exitBypass.isEmpty;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: 4,
      children: [
        Text(
          tr(context, 'Direct bypass'),
          style: theme.textTheme.labelSmall?.copyWith(
            color: theme.colorScheme.onSurfaceVariant,
          ),
        ),
        InkWell(
          key: const ValueKey('overview-direct-bypass-field'),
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
                      fontFamily: hasAny ? 'monospace' : null,
                      color: hasAny
                          ? theme.colorScheme.onSurface
                          : theme.colorScheme.onSurfaceVariant,
                    ),
                  ),
                ),
                if (ruleCount > 0)
                  CockpitStatusPill(
                    label: '$ruleCount',
                    tone: PillTone.info,
                    compact: true,
                  )
                else if (exitBypass.directDns.isNotEmpty)
                  CockpitStatusPill(
                    label: 'DNS',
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
        fieldKey: ValueKey((selectedExit, selfIsExitNode)),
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
        onChanged: (busy || selfIsExitNode)
            ? null
            : (value) => onExitChanged(value ?? ''),
      );

  Widget _protectionSelector(BuildContext context) {
    final p = CockpitPalette.of(context);
    final theme = Theme.of(context);
    final enabled = !busy && onExitProtectionChanged != null;
    final allowStrict = canArmStrictProtection && !selfIsExitNode;
    final levels = ExitProtectionLevel.values;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      mainAxisSize: MainAxisSize.min,
      spacing: 4,
      children: [
        CockpitSelectField<ExitProtectionLevel>(
          key: const ValueKey('exit-protection-select'),
          fieldKey: ValueKey((exitProtection, exitProtectionRevision, selfIsExitNode)),
          label: tr(context, 'Exit protection'),
          value: exitProtection,
          selectedItemBuilder: (context) => [
            for (final level in levels)
              Align(
                alignment: AlignmentDirectional.centerStart,
                child: Text(
                  tr(context, level.labelKey),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                ),
              ),
          ],
          items: [
            for (final level in levels)
              DropdownMenuItem<ExitProtectionLevel>(
                value: level,
                enabled:
                    (!recoveryOnly || level.index <= exitProtection.index) &&
                    (level != ExitProtectionLevel.strictNoFallback || allowStrict),
                child: Padding(
                  padding: const EdgeInsets.symmetric(vertical: 4),
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    crossAxisAlignment: CrossAxisAlignment.start,
                    spacing: 2,
                    children: [
                      Text(
                        tr(context, level.labelKey),
                        style: theme.textTheme.bodyMedium?.copyWith(
                          fontSize: 13,
                          color:
                              (level == ExitProtectionLevel.strictNoFallback &&
                                  !allowStrict)
                              ? p.disabledText
                              : p.ink,
                        ),
                      ),
                      if (level == ExitProtectionLevel.strictNoFallback &&
                          !allowStrict)
                        Text(
                          tr(
                            context,
                            selfIsExitNode
                                ? 'Unavailable while this device is an exit node'
                                : selectedExit.isEmpty
                                ? 'Select a global exit node first'
                                : 'Strict protection requires active system exit routes.',
                          ),
                          style: theme.textTheme.bodySmall?.copyWith(
                            fontSize: 11,
                            color: p.muted,
                          ),
                        ),
                    ],
                  ),
                ),
              ),
          ],
          onChanged: !enabled
              ? null
              : (value) {
                  if (value != null) onExitProtectionChanged!(value);
                },
        ),
        Text(
          tr(context, exitProtection.descriptionKey),
          style: theme.textTheme.bodySmall?.copyWith(
            fontSize: 11.5,
            color: exitProtection == ExitProtectionLevel.strictNoFallback
                ? p.warn
                : p.muted,
            height: 1.3,
          ),
        ),
      ],
    );
  }

  Widget buildPanel(
    BuildContext context, {
    required bool sideBySide,
    Widget? exitLink,
  }) {
    final p = CockpitPalette.of(context);
    final style = Theme.of(context).textTheme.bodySmall;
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
    final blockL2 = onBlockL2OutboundChanged == null
        ? null
        : Tooltip(
            message: tr(
              context,
              'Blocks local broadcast, multicast (mDNS/LLMNR/SSDP), and unauthorized L2 frames (LLDP/CDP/STP/non-gateway ARP) on physical interfaces while using an exit node.',
            ),
            child: InkWell(
              key: const ValueKey('overview-block-l2-outbound'),
              borderRadius: BorderRadius.circular(6),
              onTap: busy
                  ? null
                  : () => onBlockL2OutboundChanged!(!blockL2Outbound),
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Checkbox(
                    value: blockL2Outbound,
                    materialTapTargetSize: MaterialTapTargetSize.shrinkWrap,
                    visualDensity: VisualDensity.compact,
                    onChanged: busy
                        ? null
                        : (value) => onBlockL2OutboundChanged!(value == true),
                  ),
                  Flexible(
                    child: Padding(
                      padding: const EdgeInsets.only(right: 6),
                      child: Text(
                        tr(context, 'Block L2 outbound'),
                        style: style,
                        overflow: TextOverflow.ellipsis,
                      ),
                    ),
                  ),
                ],
              ),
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
            if (onApplyExit != null || onExitProtectionChanged != null) ...[
              if (selfIsExitNode) ...[
                CockpitNoticeBanner(
                  tone: PillTone.warn,
                  message: tr(
                    context,
                    '${transportStatus?['exitConflictPending'] ?? ''}'.isNotEmpty
                        ? 'The exit selection was cleared. Removal of the previous system routes is not yet confirmed.'
                        : 'This device is approved as an exit node and cannot use another global exit node.',
                  ),
                ),
                Align(
                  alignment: Alignment.centerLeft,
                  child: OutlinedButton.icon(
                    onPressed: () =>
                        unawaited(showSelfExitConflictDialog(context)),
                    style: compactCockpitButtonStyle(context),
                    icon: const Icon(Icons.info_outline_rounded, size: 15),
                    label: Text(tr(context, 'Details')),
                  ),
                ),
              ],
              if (onApplyExit != null &&
                  sideBySide &&
                  MediaQuery.textScalerOf(context).scale(12) <= 14.4)
                Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  spacing: 10,
                  children: [
                    Expanded(
                      child: _selector(
                        context,
                        label: tr(context, 'Global exit node'),
                      ),
                    ),
                    Expanded(child: _protectionSelector(context)),
                  ],
                )
              else ...[
                if (onApplyExit != null)
                  _selector(context, label: tr(context, 'Global exit node')),
                _protectionSelector(context),
              ],
              if (onApplyExit != null && !recoveryOnly) ...[
                ?internetSelector,
                _bypassField(context),
                Wrap(
                  alignment: WrapAlignment.spaceBetween,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  spacing: 8,
                  runSpacing: 6,
                  children: [
                    Wrap(
                      crossAxisAlignment: WrapCrossAlignment.center,
                      spacing: 8,
                      runSpacing: 4,
                      children: [lan, ?blockL2],
                    ),
                    apply,
                  ],
                ),
              ],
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

extension _LocalNodeOverviewExitActions on _LocalNodeOverviewState {
  bool get _hasPendingBypassChanges =>
      _bypassSettings != ExitBypassSettings.fromStatus(widget.status);

  Future<void> _handleExitProtectionChanged(ExitProtectionLevel next) async {
    final change = widget.onChangeExitProtection;
    if (change == null || widget.busy || _confirmingExitProtection) {
      _updateState(() => _exitProtectionRevision++);
      return;
    }
    if (next == _exitProtection) {
      _updateState(() => _exitProtectionRevision++);
      return;
    }
    _updateState(() => _exitProtectionRevision++);

    String? confirmedExit;
    if (next == ExitProtectionLevel.strictNoFallback) {
      if (_selfIsExitNode) return;
      final liveExit = _liveExitNode;
      final selectedExit = _selectedExit.trim();
      if (liveExit.isEmpty ||
          selectedExit.isEmpty ||
          liveExit != selectedExit) {
        return;
      }
      confirmedExit = liveExit;
      final liveBypass = ExitBypassSettings.fromStatus(widget.status);
      final effectiveAllowLan = widget.status?['allowLanAccess'] != false;
      _confirmingExitProtection = true;
      var confirmed = false;
      try {
        confirmed = await showExitNoFallbackConfirmDialog(
          context,
          exitNode: confirmedExit,
          allowLan: effectiveAllowLan,
          exitBypass: liveBypass.ips,
          exitBypassDomains: liveBypass.domains,
        );
      } finally {
        _confirmingExitProtection = false;
      }
      if (!mounted) return;
      _updateState(() => _exitProtectionRevision++);
      if (!confirmed) return;
      final latestLiveExit = _liveExitNode;
      final latestSelectedExit = _selectedExit.trim();
      if (latestLiveExit.isEmpty ||
          latestSelectedExit.isEmpty ||
          latestLiveExit != confirmedExit ||
          latestSelectedExit != confirmedExit) {
        showNotice(
          context,
          'The global exit node changed while confirming; exit protection was not enabled.',
        );
        return;
      }
    }

    await change(next, expectedExitNode: confirmedExit);
    if (mounted) {
      _updateState(() => _exitProtectionRevision++);
    }
  }

  Future<void> _openBypassDialog() async {
    final updated = await showExitBypassSettingsDialog(
      context,
      initialSettings: _bypassSettings,
    );
    if (updated == null || !mounted) return;
    _updateState(() => _bypassSettings = updated);
    final apply = widget.onApplyExitNode;
    if (apply != null) {
      unawaited(
        apply(
          null,
          _allowLan,
          updated.ips,
          settingsOnly: true,
          bypassDomains: updated.domains,
          bypassDns: updated.directDns,
        ),
      );
    }
  }

  void _applyExitChange({
    String? exitNode,
    bool? allowLan,
    bool? blockL2Outbound,
    bool submitBypass = false,
  }) {
    final nextExit = exitNode ?? _selectedExit;
    final nextAllowLan = allowLan ?? _allowLan;
    final nextBlockL2 = blockL2Outbound ?? _blockL2Outbound;
    if (_selfIsExitNode && nextExit.trim().isNotEmpty) {
      unawaited(
        showSelfExitConflictDialog(context, attemptedExitNode: nextExit.trim()),
      );
      return;
    }
    if (!submitBypass &&
        nextExit == _selectedExit &&
        nextAllowLan == _allowLan &&
        nextBlockL2 == _blockL2Outbound) {
      return;
    }
    _updateState(() {
      _selectedExit = nextExit;
      _allowLan = nextAllowLan;
      _blockL2Outbound = nextBlockL2;
    });
    final apply = widget.onApplyExitNode;
    if (apply == null) return;
    final bypassChanged = submitBypass && _hasPendingBypassChanges;
    unawaited(
      apply(
        exitNode,
        nextAllowLan,
        bypassChanged ? _bypassSettings.ips : null,
        blockL2Outbound: blockL2Outbound,
        settingsOnly: exitNode == null && !submitBypass,
        bypassDomains: bypassChanged ? _bypassSettings.domains : null,
        bypassDns: bypassChanged ? _bypassSettings.directDns : null,
      ),
    );
  }
}

extension _SelfExitConflictWatcher on _LocalNodeOverviewState {
  void _checkSelfExitConflict({required bool initial}) {
    final status = widget.recoveringExit ? null : widget.status;
    if (status == null) {
      if (!initial) {
        _prevSelfIsExitNode = false;
        _prevLiveExitNode = '';
      }
      return;
    }
    final selfIsExit = isSelfExitNodeStatus(status);
    final liveExit = '${status['exitNode'] ?? ''}'.trim();
    final conflictCleared = '${status['exitConflictCleared'] ?? ''}'.trim();

    if (!selfIsExit) {
      _acknowledgedConflictKey = null;
      _prevSelfIsExitNode = false;
      _prevLiveExitNode = liveExit;
      return;
    }

    String? clearedToNotify;
    if (conflictCleared.isNotEmpty &&
        conflictCleared != _acknowledgedConflictKey) {
      clearedToNotify = conflictCleared;
    } else if (!initial &&
        '${status['exitConflictPending'] ?? ''}'.isEmpty &&
        status['exitSystemRoutes'] != true &&
        '${status['networkError'] ?? ''}'.isEmpty &&
        !_prevSelfIsExitNode &&
        _prevLiveExitNode.isNotEmpty &&
        _prevLiveExitNode != _acknowledgedConflictKey) {
      clearedToNotify = _prevLiveExitNode;
    }

    _prevSelfIsExitNode = selfIsExit;
    _prevLiveExitNode = liveExit;

    if (clearedToNotify != null && !_conflictDialogOpen) {
      final cleared = clearedToNotify;
      _acknowledgedConflictKey = cleared;
      _conflictDialogOpen = true;
      WidgetsBinding.instance.addPostFrameCallback((_) async {
        if (!mounted) {
          _conflictDialogOpen = false;
          return;
        }
        try {
          await showSelfExitConflictDialog(context, clearedExitNode: cleared);
        } finally {
          _conflictDialogOpen = false;
        }
      });
    }
  }
}
