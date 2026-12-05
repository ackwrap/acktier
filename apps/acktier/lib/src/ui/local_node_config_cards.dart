part of 'local_node_pages.dart';

extension _LocalNodeConfigBottomCards on _LocalNodeConfigTabState {
  Widget _buildConfigOperationsCard(
    BuildContext context,
    CockpitPalette p,
    TrustedNodeIdentity? signing,
  ) => CockpitSectionCard(
    padding: const EdgeInsets.all(20),
    spacing: 12,
    icon: Icons.build_circle_outlined,
    title: 'Configuration operations',
    trailing: CockpitStatusPill(
      label: tr(
        context,
        signing == null
            ? 'Standard node'
            : (signing.centerUrl == null
                  ? 'Trusted signer found'
                  : 'Network owner'),
      ),
      tone: signing?.centerUrl != null ? PillTone.ok : PillTone.neutral,
      dot: signing?.centerUrl != null,
      compact: true,
    ),
    children: [
      Wrap(
        spacing: 8,
        runSpacing: 8,
        crossAxisAlignment: WrapCrossAlignment.center,
        children: [
          OutlinedButton.icon(
            onPressed: widget.busy
                ? null
                : (signing?.centerUrl != null
                      ? widget.onOpenTrustedPolicy
                      : () => widget.onOpenTrustedNode(
                          _serverCtrl.text.trim(),
                        )),
            style: !widget.busy && signing?.centerUrl == null
                ? compactCockpitButtonStyle(context).copyWith(
                    foregroundColor: WidgetStatePropertyAll(p.teal),
                    backgroundColor: WidgetStatePropertyAll(p.accentWash),
                    side: WidgetStatePropertyAll(
                      BorderSide(color: p.accentBorder),
                    ),
                  )
                : compactCockpitButtonStyle(context),
            icon: Icon(
              signing?.centerUrl != null
                  ? Icons.admin_panel_settings_outlined
                  : Icons.verified_user_outlined,
              size: 15,
            ),
            label: Text(
              tr(
                context,
                signing == null
                    ? 'Pair as trusted node'
                    : (signing.centerUrl == null
                          ? 'Connect signing center'
                          : 'Manage network'),
              ),
            ),
          ),
          if (signing?.centerUrl != null)
            OutlinedButton(
              onPressed: widget.busy
                  ? null
                  : () => widget.onOpenTrustedNode(_serverCtrl.text.trim()),
              style: compactCockpitButtonStyle(context),
              child: Text(tr(context, 'Re-pair trusted node')),
            ),
          OutlinedButton(
            onPressed: widget.busy
                ? null
                : () => showOwnerTrustDialog(
                    context,
                    executable: widget.executable,
                    store: widget.trustStore,
                  ),
            style: compactCockpitButtonStyle(context),
            child: Text(tr(context, 'Owner trust')),
          ),
          OutlinedButton(
            onPressed: widget.busy ? null : _exportConfig,
            style: compactCockpitButtonStyle(context),
            child: Text(tr(context, 'Export config JSON')),
          ),
          OutlinedButton(
            onPressed: widget.busy ? null : _importConfig,
            style: compactCockpitButtonStyle(context),
            child: Text(tr(context, 'Import config JSON')),
          ),
          if (widget.onDeleteEnrollment != null)
            OutlinedButton(
              onPressed: widget.busy ? null : _confirmDeleteEnrollment,
              style: compactCockpitButtonStyle(context).copyWith(
                foregroundColor: WidgetStatePropertyAll(p.danger),
                backgroundColor: WidgetStatePropertyAll(p.dangerSoft),
                side: WidgetStatePropertyAll(
                  BorderSide(color: p.danger.withValues(alpha: .42)),
                ),
              ),
              child: Text(tr(context, 'Delete local mesh config')),
            ),
        ],
      ),
      if (signing?.centerUrl case final signedCenter?)
        CockpitInsetBox(
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
          child: CockpitMetaRow(
            label: 'Signing center',
            value: signedCenter,
            monospace: true,
            copyable: true,
          ),
        ),
      Theme(
        data: Theme.of(context).copyWith(dividerColor: Colors.transparent),
        child: ExpansionTile(
          tilePadding: EdgeInsets.zero,
          childrenPadding: const EdgeInsets.only(top: 6),
          title: Text(
            tr(context, 'Advanced options'),
            style: Theme.of(
              context,
            ).textTheme.labelLarge?.copyWith(color: p.muted),
          ),
          children: [
            Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 10,
              children: [
                CockpitField(
                  controller: _trustedDirCtrl,
                  monospace: true,
                  label: tr(
                    context,
                    'Trusted signing directory (absolute path)',
                  ),
                  hint: desktopTrustedSigningDirectory(),
                  onSubmitted: (v) => widget.onDetectTrustedDir(v.trim()),
                ),
                ButtonRow(
                  children: [
                    OutlinedButton.icon(
                      onPressed: widget.busy
                          ? null
                          : () => widget.onDetectTrustedDir(
                              _trustedDirCtrl.text.trim(),
                            ),
                      style: compactCockpitButtonStyle(context),
                      icon: const Icon(Icons.folder_open_rounded, size: 16),
                      label: Text(tr(context, 'Detect signing directory')),
                    ),
                  ],
                ),
              ],
            ),
          ],
        ),
      ),
    ],
  );

  Widget _buildDaemonServiceCard(
    BuildContext context,
    CockpitPalette p,
    bool serviceInstalled,
    bool canChangeService,
  ) => CockpitSectionCard(
    padding: const EdgeInsets.all(20),
    spacing: 12,
    icon: Icons.terminal_rounded,
    title: 'Local daemon & OS service',
    subtitle:
        'Communicates over OS-kernel Named Pipe / Unix Domain Socket with real-time event streaming.',
    trailing: CockpitStatusPill(
      label: tr(context, widget.isKernelIpc ? 'Kernel IPC' : 'Loopback HTTP'),
      tone: widget.isKernelIpc ? PillTone.ok : PillTone.info,
      dot: widget.streamingActive,
      compact: true,
    ),
    children: [
      CockpitResponsiveGrid(
        minItemWidth: 360,
        maxColumns: 2,
        children: [
          CockpitInsetBox(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 8,
              children: [
                CockpitMetaRow(
                  label: 'Local daemon',
                  value: tr(context, widget.daemonState),
                  trailing: widget.serviceStatus == null
                      ? null
                      : CockpitStatusPill(
                          label:
                              '${widget.serviceStatus!.serviceName} · ${tr(context, widget.serviceStatus!.installed ? (widget.serviceStatus!.running ? 'Service running' : 'Service stopped') : 'Not installed')}',
                          tone: widget.serviceStatus!.running
                              ? PillTone.ok
                              : (widget.serviceStatus!.installed
                                    ? PillTone.warn
                                    : PillTone.neutral),
                          dot: widget.serviceStatus!.running,
                          compact: true,
                          maxLines: null,
                        ),
                ),
                CockpitMetaRow(
                  label: 'Active channel',
                  value: widget.activeEndpoint,
                  monospace: true,
                  copyable: true,
                  divider: true,
                ),
                Divider(height: 1, color: p.border),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    OutlinedButton.icon(
                      onPressed: canChangeService
                          ? () => widget.onServiceAction(
                              serviceInstalled ? 'uninstall' : 'install',
                              serviceInstalled
                                  ? 'System service uninstalled'
                                  : 'System service installed',
                            )
                          : null,
                      style: compactCockpitButtonStyle(context),
                      icon: Icon(
                        serviceInstalled
                            ? Icons.delete_outline_rounded
                            : Icons.install_desktop_rounded,
                        size: 15,
                      ),
                      label: Text(
                        tr(
                          context,
                          serviceInstalled
                              ? 'Uninstall system service'
                              : 'Install system service',
                        ),
                      ),
                    ),
                    if (serviceInstalled &&
                        widget.serviceStatus?.running != true)
                      OutlinedButton.icon(
                        onPressed: widget.onStartDaemon,
                        style: compactCockpitButtonStyle(context),
                        icon: const Icon(Icons.play_arrow_rounded, size: 16),
                        label: Text(tr(context, 'Start service')),
                      ),
                    if (widget.serviceStatus?.running == true)
                      OutlinedButton.icon(
                        onPressed: widget.busy
                            ? null
                            : () => widget.onServiceAction(
                                'stop',
                                'System service stopped',
                              ),
                        style: compactCockpitButtonStyle(context),
                        icon: const Icon(Icons.stop_rounded, size: 16),
                        label: Text(tr(context, 'Stop service')),
                      ),
                    OutlinedButton.icon(
                      onPressed: widget.onRestartDaemon,
                      style: compactCockpitButtonStyle(context),
                      icon: const Icon(Icons.restart_alt_rounded, size: 16),
                      label: Text(tr(context, 'Restart acktierd')),
                    ),
                  ],
                ),
              ],
            ),
          ),
          Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            mainAxisSize: MainAxisSize.min,
            spacing: 12,
            children: [
              Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                spacing: 10,
                children: [
                  Expanded(
                    child: CockpitField(
                      controller: _apiCtrl,
                      monospace: true,
                      label: tr(context, 'IPC endpoint override (blank = auto)'),
                      hint: widget.activeEndpoint,
                    ),
                  ),
                  Expanded(
                    child: CockpitField(
                      controller: _exeCtrl,
                      monospace: true,
                      label: tr(context, 'acktierd executable'),
                    ),
                  ),
                ],
              ),
              ButtonRow(
                children: [
                  CockpitActionButton(
                    label: tr(context, 'Apply'),
                    icon: Icons.check_rounded,
                    onPressed: widget.busy
                        ? null
                        : () => widget.onApplyDaemonSettings(
                            _apiCtrl.text.trim(),
                            _exeCtrl.text.trim(),
                          ),
                  ),
                  OutlinedButton.icon(
                    onPressed: widget.busy ? null : widget.onStartDaemon,
                    icon: const Icon(Icons.play_arrow_rounded, size: 16),
                    label: Text(tr(context, 'Start local daemon')),
                  ),
                ],
              ),
            ],
          ),
        ],
      ),
    ],
  );
}
