import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';

import '../l10n.dart';
import '../services/center.dart';
import '../services/daemon_service.dart';
import '../services/enrollment_trust.dart';
import '../services/local_node.dart';
import 'cockpit_controls.dart';
import 'cockpit_widgets.dart';
import 'local_node_enrollment.dart';
import 'local_node_trust_import.dart';
import 'shared.dart';
import 'theme.dart';

class LocalNodeLogsTab extends StatefulWidget {
  const LocalNodeLogsTab({
    super.key,
    required this.entries,
    required this.paused,
    required this.onTogglePause,
    required this.onClear,
  });

  final List<({String time, String level, String tag, String message})> entries;
  final bool paused;
  final VoidCallback onTogglePause;
  final VoidCallback onClear;

  @override
  State<LocalNodeLogsTab> createState() => _LocalNodeLogsTabState();
}

class _LocalNodeLogsTabState extends State<LocalNodeLogsTab> {
  String _level = 'all';
  String _query = '';

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final q = _query.trim().toLowerCase();
    final filtered = widget.entries
        .where((e) {
          if (_level != 'all' && e.level.toLowerCase() != _level) return false;
          if (q.isEmpty) return true;
          return '${e.tag} ${e.message} ${e.level}'.toLowerCase().contains(q);
        })
        .toList(growable: false);

    final infoCount = widget.entries.where((e) => e.level == 'INFO').length;
    final warnCount = widget.entries.where((e) => e.level == 'WARN').length;
    final errCount = widget.entries.where((e) => e.level == 'ERR').length;

    return AppPage(
      children: [
        CockpitResponsiveGrid(
          minItemWidth: 190,
          maxColumns: 4,
          children: [
            CockpitKpiCard(
              icon: Icons.article_outlined,
              label: tr(context, 'Total'),
              value: '${widget.entries.length}',
              tone: PillTone.info,
              subtitle: tr(context, 'Buffered telemetry events'),
            ),
            CockpitKpiCard(
              icon: Icons.check_circle_outline_rounded,
              label: 'INFO / MESH',
              value: '$infoCount',
              tone: PillTone.ok,
              subtitle: tr(context, 'Normal link & route events'),
            ),
            CockpitKpiCard(
              icon: Icons.warning_amber_rounded,
              label: 'WARN',
              value: '$warnCount',
              tone: warnCount > 0 ? PillTone.warn : PillTone.neutral,
              subtitle: tr(context, 'Relay fallback or roaming'),
            ),
            CockpitKpiCard(
              icon: Icons.error_outline_rounded,
              label: 'ERR / DROP',
              value: '$errCount',
              tone: errCount > 0 ? PillTone.danger : PillTone.neutral,
              subtitle: tr(context, 'ACL drops or transport errors'),
            ),
          ],
        ),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(18),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 12,
              children: [
                Wrap(
                  alignment: WrapAlignment.spaceBetween,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  spacing: 12,
                  runSpacing: 8,
                  children: [
                    CockpitSegmentedBar<String>(
                      compact: true,
                      selected: _level,
                      options: [
                        (value: 'all', label: tr(context, 'All')),
                        (value: 'info', label: 'INFO'),
                        (value: 'warn', label: 'WARN'),
                        (value: 'err', label: 'ERR'),
                      ],
                      onSelected: (v) => setState(() => _level = v),
                    ),
                    Wrap(
                      spacing: 8,
                      runSpacing: 8,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: [
                        CockpitSearchField(
                          value: _query,
                          hint: 'Filter logs',
                          width: 210,
                          onChanged: (v) => setState(() => _query = v),
                        ),
                        OutlinedButton.icon(
                          onPressed: widget.onTogglePause,
                          style: compactCockpitButtonStyle(context),
                          icon: Icon(
                            widget.paused
                                ? Icons.play_arrow_rounded
                                : Icons.pause_rounded,
                            size: 15,
                          ),
                          label: Text(
                            tr(context, widget.paused ? 'Resume' : 'Pause'),
                          ),
                        ),
                        OutlinedButton.icon(
                          onPressed: filtered.isEmpty
                              ? null
                              : () async {
                                  final text = filtered
                                      .map(
                                        (e) =>
                                            '${e.time} [${e.level}] ${e.tag}: ${e.message}',
                                      )
                                      .join('\n');
                                  await Clipboard.setData(
                                    ClipboardData(text: text),
                                  );
                                  if (context.mounted) {
                                    showNotice(context, 'Copied');
                                  }
                                },
                          style: compactCockpitButtonStyle(context),
                          icon: const Icon(Icons.copy_rounded, size: 15),
                          label: Text(tr(context, 'Copy')),
                        ),
                        TextButton(
                          onPressed: widget.onClear,
                          style: compactCockpitButtonStyle(context),
                          child: Text(tr(context, 'Clear')),
                        ),
                      ],
                    ),
                  ],
                ),
                Container(
                  constraints: const BoxConstraints(minHeight: 280),
                  padding: const EdgeInsets.all(14),
                  decoration: BoxDecoration(
                    color: const Color(0xFF0E171F),
                    borderRadius: BorderRadius.circular(12),
                    border: Border.all(color: p.borderStrong),
                  ),
                  child: filtered.isEmpty
                      ? Center(
                          child: Text(
                            tr(context, 'No entries'),
                            style: const TextStyle(color: Color(0xFF8CA2B5)),
                          ),
                        )
                      : Column(
                          crossAxisAlignment: CrossAxisAlignment.stretch,
                          spacing: 6,
                          children: [
                            for (final line in filtered)
                              _LogLineRow(entry: line),
                          ],
                        ),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }
}

class _LogLineRow extends StatelessWidget {
  const _LogLineRow({required this.entry});

  final ({String time, String level, String tag, String message}) entry;

  @override
  Widget build(BuildContext context) {
    final levelColor = switch (entry.level) {
      'ERR' => const Color(0xFFF87171),
      'WARN' => const Color(0xFFFBBF24),
      _ => const Color(0xFF34D399),
    };
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      spacing: 10,
      children: [
        Text(
          entry.time,
          style: const TextStyle(
            fontFamily: 'monospace',
            fontSize: 12,
            color: Color(0xFF6E8599),
          ),
        ),
        Container(
          padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 1),
          decoration: BoxDecoration(
            color: levelColor.withValues(alpha: .16),
            borderRadius: BorderRadius.circular(4),
          ),
          child: Text(
            entry.level,
            style: TextStyle(
              fontFamily: 'monospace',
              fontSize: 11,
              fontWeight: FontWeight.w700,
              color: levelColor,
            ),
          ),
        ),
        Text(
          '[${entry.tag}]',
          style: const TextStyle(
            fontFamily: 'monospace',
            fontSize: 12,
            color: Color(0xFF60A5FA),
            fontWeight: FontWeight.w600,
          ),
        ),
        Expanded(
          child: SelectableText(
            entry.message,
            style: const TextStyle(
              fontFamily: 'monospace',
              fontSize: 12,
              color: Color(0xFFE2ECF5),
            ),
          ),
        ),
      ],
    );
  }
}

class LocalNodeConfigTab extends StatefulWidget {
  const LocalNodeConfigTab({
    super.key,
    required this.apiUrl,
    required this.activeEndpoint,
    required this.isKernelIpc,
    required this.streamingActive,
    required this.serviceStatus,
    required this.executable,
    required this.trustStore,
    required this.trustedDir,
    required this.trustedIdentity,
    required this.status,
    required this.membershipLabel,
    required this.daemonState,
    required this.centerUrl,
    required this.canInstallService,
    required this.busy,
    required this.onApplyDaemonSettings,
    required this.onDetectTrustedDir,
    required this.onStartDaemon,
    required this.onRestartDaemon,
    required this.onServiceAction,
    required this.onFinishTrustedSetup,
    required this.onJoin,
    required this.onDisconnect,
    required this.onOpenCenterAdmin,
    required this.onOpenTrustedNode,
    required this.onOpenTrustedPolicy,
  });

  final String apiUrl;
  final String activeEndpoint;
  final bool isKernelIpc;
  final bool streamingActive;
  final DaemonServiceStatus? serviceStatus;
  final String executable;
  final EnrollmentTrustStore trustStore;
  final String trustedDir;
  final TrustedNodeIdentity? trustedIdentity;
  final Json? status;
  final String membershipLabel;
  final String daemonState;
  final String? centerUrl;
  final bool canInstallService;
  final bool busy;
  final void Function(String apiUrl, String executable) onApplyDaemonSettings;
  final ValueChanged<String> onDetectTrustedDir;
  final VoidCallback? onStartDaemon;
  final VoidCallback? onRestartDaemon;
  final Future<void> Function(String action, String notice) onServiceAction;
  final VoidCallback? onFinishTrustedSetup;
  final Future<void> Function(Json upBody)? onJoin;
  final VoidCallback? onDisconnect;
  final VoidCallback onOpenCenterAdmin;
  final ValueChanged<String> onOpenTrustedNode;
  final VoidCallback onOpenTrustedPolicy;

  String get joinUrl => centerUrl ?? trustedIdentity?.centerUrl ?? '';

  @override
  State<LocalNodeConfigTab> createState() => _LocalNodeConfigTabState();
}

class _LocalNodeConfigTabState extends State<LocalNodeConfigTab> {
  late final _apiCtrl = TextEditingController(text: widget.apiUrl);
  late final _exeCtrl = TextEditingController(text: widget.executable);
  late final _trustedDirCtrl = TextEditingController(text: widget.trustedDir);
  late final _serverCtrl = TextEditingController(text: widget.joinUrl);
  final _authKeyCtrl = TextEditingController();
  late final _hostnameCtrl = TextEditingController(
    text: '${widget.status?['selfName'] ?? ''}',
  );
  final _routesCtrl = TextEditingController();
  String _relayMode = 'auto';
  bool _canRelay = false;

  @override
  void didUpdateWidget(LocalNodeConfigTab oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.joinUrl != widget.joinUrl &&
        (_serverCtrl.text == oldWidget.joinUrl ||
            widget.trustedIdentity?.usesCenter(widget.joinUrl) == true)) {
      _serverCtrl.text = widget.joinUrl;
    }
    if (oldWidget.trustedDir != widget.trustedDir &&
        _trustedDirCtrl.text == oldWidget.trustedDir) {
      _trustedDirCtrl.text = widget.trustedDir;
    }
  }

  @override
  void dispose() {
    _apiCtrl.dispose();
    _exeCtrl.dispose();
    _trustedDirCtrl.dispose();
    _serverCtrl.dispose();
    _authKeyCtrl.dispose();
    _hostnameCtrl.dispose();
    _routesCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final appearance = AppAppearance.maybeOf(context);
    final isZh = Localizations.localeOf(context).languageCode == 'zh';
    final authorized = hasCenterAuthorization(widget.status);
    final signing = widget.trustedIdentity;
    final useSigningCenter = signing?.usesCenter(widget.joinUrl) == true;

    return AppPage(
      children: [
        CockpitResponsiveGrid(
          minItemWidth: 360,
          maxColumns: 2,
          children: [
            Card(
              child: Padding(
                padding: const EdgeInsets.all(20),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  spacing: 13,
                  children: [
                    CockpitPanelHeader(
                      icon: Icons.bolt_rounded,
                      title: signing == null
                          ? 'Join or update node'
                          : 'Local network node',
                      subtitle: signing == null
                          ? 'Join a center before starting acktierd or viewing network data.'
                          : 'This device connects using its own network identity.',
                      trailing: CockpitStatusPill(
                        label: tr(context, widget.membershipLabel),
                        tone: authorized ? PillTone.ok : PillTone.neutral,
                        dot: true,
                        compact: true,
                      ),
                    ),
                    if (useSigningCenter)
                      Text(
                        '${tr(context, 'Signing center')}: ${widget.joinUrl}',
                      )
                    else ...[
                      Text(
                        '${tr(context, 'Saved center URL')}: ${widget.centerUrl ?? '—'}',
                      ),
                      TextField(
                        controller: _serverCtrl,
                        decoration: InputDecoration(
                          labelText: tr(context, 'Node control URL'),
                          hintText: 'https://mesh.example.com:8443',
                          prefixIcon: const Icon(Icons.dns_outlined, size: 18),
                        ),
                      ),
                    ],
                    if (!useSigningCenter) ...[
                      LocalNodeEnrollmentCodeField(controller: _authKeyCtrl),
                      LocalNodeTrustFileOption(
                        executable: widget.executable,
                        store: widget.trustStore,
                      ),
                    ],
                    Row(
                      spacing: 10,
                      children: [
                        Expanded(
                          child: TextField(
                            controller: _hostnameCtrl,
                            decoration: InputDecoration(
                              labelText: tr(context, 'Hostname (optional)'),
                            ),
                          ),
                        ),
                        Expanded(
                          child: DropdownButtonFormField<String>(
                            initialValue: _relayMode,
                            decoration: InputDecoration(
                              labelText: tr(context, 'Relay mode'),
                            ),
                            items: const [
                              DropdownMenuItem(
                                value: 'auto',
                                child: Text('Auto'),
                              ),
                              DropdownMenuItem(value: 'on', child: Text('On')),
                              DropdownMenuItem(
                                value: 'off',
                                child: Text('Off'),
                              ),
                            ],
                            onChanged: (v) {
                              if (v != null) setState(() => _relayMode = v);
                            },
                          ),
                        ),
                      ],
                    ),
                    TextField(
                      controller: _routesCtrl,
                      decoration: InputDecoration(
                        labelText: tr(context, 'Advertised routes (CIDR)'),
                        hintText: '192.168.1.0/24, 0.0.0.0/0',
                      ),
                    ),
                    SwitchListTile(
                      contentPadding: EdgeInsets.zero,
                      title: Text(tr(context, 'Relay-capable')),
                      value: _canRelay,
                      onChanged: (v) => setState(() => _canRelay = v),
                    ),
                    ButtonRow(
                      children: [
                        CockpitActionButton(
                          label: tr(context, 'Join network'),
                          icon: Icons.bolt_rounded,
                          onPressed: widget.busy
                              ? null
                              : widget.onFinishTrustedSetup ??
                                    (widget.onJoin == null
                                        ? null
                                        : () {
                                            final routes = _routesCtrl.text
                                                .split(RegExp(r'[,;\n]+'))
                                                .map((s) => s.trim())
                                                .where((s) => s.isNotEmpty)
                                                .toList();
                                            widget.onJoin!({
                                              'serverUrl': useSigningCenter
                                                  ? widget.joinUrl
                                                  : _serverCtrl.text.trim(),
                                              if (!useSigningCenter &&
                                                  _authKeyCtrl.text
                                                      .trim()
                                                      .isNotEmpty)
                                                'authKey': _authKeyCtrl.text
                                                    .trim(),
                                              if (_hostnameCtrl.text
                                                  .trim()
                                                  .isNotEmpty)
                                                'hostname': _hostnameCtrl.text
                                                    .trim(),
                                              if (routes.isNotEmpty)
                                                'advertisedRoutes': routes,
                                              'relayMode': _relayMode,
                                              'canRelay': _canRelay,
                                            });
                                          }),
                        ),
                        OutlinedButton.icon(
                          onPressed: widget.busy ? null : widget.onDisconnect,
                          icon: const Icon(Icons.power_settings_new_rounded),
                          label: Text(tr(context, 'Disconnect')),
                        ),
                      ],
                    ),
                  ],
                ),
              ),
            ),
            Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 14,
              children: [
                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(20),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      spacing: 12,
                      children: [
                        CockpitPanelHeader(
                          icon: Icons.terminal_rounded,
                          title: 'Local daemon & OS service',
                          subtitle: 'Communicates over OS-kernel Named Pipe / Unix Domain Socket with real-time event streaming.',
                          trailing: CockpitStatusPill(
                            label: tr(
                              context,
                              widget.isKernelIpc
                                  ? 'Kernel IPC'
                                  : 'Loopback HTTP',
                            ),
                            tone: widget.isKernelIpc
                                ? PillTone.ok
                                : PillTone.info,
                            dot: widget.streamingActive,
                            compact: true,
                          ),
                        ),
                        Container(
                          padding: const EdgeInsets.symmetric(
                            horizontal: 12,
                            vertical: 10,
                          ),
                          decoration: BoxDecoration(
                            color: CockpitPalette.of(context).cardSubtle,
                            borderRadius: BorderRadius.circular(10),
                            border: Border.all(
                              color: CockpitPalette.of(context).border,
                            ),
                          ),
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.stretch,
                            spacing: 6,
                            children: [
                              Text(
                                '${tr(context, 'Local daemon')}: ${tr(context, widget.daemonState)}',
                              ),
                              Wrap(
                                alignment: WrapAlignment.spaceBetween,
                                crossAxisAlignment: WrapCrossAlignment.center,
                                spacing: 8,
                                runSpacing: 4,
                                children: [
                                  Text(
                                    '${tr(context, 'Active channel')}: ${widget.activeEndpoint}',
                                    style: Theme.of(context).textTheme.bodySmall
                                        ?.copyWith(fontFamily: 'monospace'),
                                  ),
                                  if (widget.serviceStatus case final svc?)
                                    CockpitStatusPill(
                                      label:
                                          '${svc.serviceName} · ${tr(context, svc.installed ? (svc.running ? 'Service running' : 'Service stopped') : 'Not installed')}',
                                      tone: svc.running
                                          ? PillTone.ok
                                          : (svc.installed
                                                ? PillTone.warn
                                                : PillTone.neutral),
                                      dot: svc.running,
                                      compact: true,
                                    ),
                                ],
                              ),
                              Wrap(
                                spacing: 8,
                                runSpacing: 8,
                                children: [
                                  if (widget.serviceStatus?.installed != true)
                                    OutlinedButton.icon(
                                      onPressed: widget.canInstallService
                                          ? () => widget.onServiceAction(
                                              'install',
                                              'System service installed',
                                            )
                                          : null,
                                      icon: const Icon(
                                        Icons.install_desktop_rounded,
                                        size: 15,
                                      ),
                                      label: Text(
                                        tr(context, 'Install system service'),
                                      ),
                                    ),
                                  if (widget.serviceStatus?.installed == true &&
                                      widget.serviceStatus?.running != true)
                                    OutlinedButton.icon(
                                      onPressed: widget.onStartDaemon,
                                      icon: const Icon(
                                        Icons.play_arrow_rounded,
                                        size: 16,
                                      ),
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
                                      icon: const Icon(
                                        Icons.stop_rounded,
                                        size: 16,
                                      ),
                                      label: Text(tr(context, 'Stop service')),
                                    ),
                                  OutlinedButton.icon(
                                    onPressed: widget.onRestartDaemon,
                                    icon: const Icon(
                                      Icons.restart_alt_rounded,
                                      size: 16,
                                    ),
                                    label: Text(
                                      tr(context, 'Restart acktierd'),
                                    ),
                                  ),
                                  if (widget.serviceStatus?.installed == true)
                                    TextButton.icon(
                                      onPressed: widget.busy
                                          ? null
                                          : () => widget.onServiceAction(
                                              'uninstall',
                                              'System service uninstalled',
                                            ),
                                      icon: const Icon(
                                        Icons.delete_outline_rounded,
                                        size: 16,
                                      ),
                                      label: Text(
                                        tr(context, 'Uninstall service'),
                                      ),
                                    ),
                                ],
                              ),
                            ],
                          ),
                        ),
                        TextField(
                          controller: _apiCtrl,
                          decoration: InputDecoration(
                            labelText: tr(
                              context,
                              'IPC endpoint override (blank = auto)',
                            ),
                            hintText: widget.activeEndpoint,
                          ),
                        ),
                        TextField(
                          controller: _exeCtrl,
                          decoration: InputDecoration(
                            labelText: tr(context, 'acktierd executable'),
                          ),
                        ),
                        ButtonRow(
                          children: [
                            FilledButton.icon(
                              onPressed: widget.busy
                                  ? null
                                  : () => widget.onApplyDaemonSettings(
                                      _apiCtrl.text.trim(),
                                      _exeCtrl.text.trim(),
                                    ),
                              icon: const Icon(Icons.check_rounded, size: 16),
                              label: Text(tr(context, 'Apply')),
                            ),
                            OutlinedButton.icon(
                              onPressed: widget.busy
                                  ? null
                                  : widget.onStartDaemon,
                              icon: const Icon(
                                Icons.play_arrow_rounded,
                                size: 16,
                              ),
                              label: Text(tr(context, 'Start local daemon')),
                            ),
                          ],
                        ),
                      ],
                    ),
                  ),
                ),
                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(20),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      spacing: 12,
                      children: [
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
                            Text(tr(context, 'Appearance')),
                            const CockpitThemeToggle(),
                          ],
                        ),
                        if (appearance != null)
                          Wrap(
                            alignment: WrapAlignment.spaceBetween,
                            crossAxisAlignment: WrapCrossAlignment.center,
                            spacing: 10,
                            runSpacing: 8,
                            children: [
                              Text(tr(context, 'Language')),
                              CockpitSegmentedBar<bool>(
                                compact: true,
                                selected: isZh,
                                options: const [
                                  (value: true, label: '简体中文'),
                                  (value: false, label: 'English'),
                                ],
                                onSelected: (wantZh) => appearance.setLocale(
                                  Locale(wantZh ? 'zh' : 'en'),
                                ),
                              ),
                            ],
                          ),
                        const Divider(height: 8),
                        Wrap(
                          alignment: WrapAlignment.spaceBetween,
                          crossAxisAlignment: WrapCrossAlignment.center,
                          spacing: 8,
                          runSpacing: 6,
                          children: [
                            Text(
                              tr(context, 'Network ownership'),
                              style: Theme.of(context).textTheme.titleSmall,
                            ),
                            CockpitStatusPill(
                              label: tr(
                                context,
                                signing == null
                                    ? 'Standard node'
                                    : signing.centerUrl == null
                                    ? 'Trusted signer found'
                                    : 'Network owner',
                              ),
                              tone: signing?.centerUrl != null
                                  ? PillTone.ok
                                  : PillTone.neutral,
                              dot: signing?.centerUrl != null,
                              compact: true,
                            ),
                          ],
                        ),
                        if (signing?.centerUrl case final address?)
                          Text('${tr(context, 'Signing center')}: $address')
                        else
                          Text(
                            tr(
                              context,
                              signing == null
                                  ? 'Pair this device only if it will sign policy for the network.'
                                  : 'Reconnect using the existing signing key.',
                            ),
                            style: Theme.of(context).textTheme.bodySmall,
                          ),
                        ButtonRow(
                          children: [
                            OutlinedButton.icon(
                              onPressed: widget.busy
                                  ? null
                                  : signing?.centerUrl != null
                                  ? widget.onOpenTrustedPolicy
                                  : () => widget.onOpenTrustedNode(
                                      _serverCtrl.text.trim(),
                                    ),
                              icon: const Icon(
                                Icons.verified_user_outlined,
                                size: 16,
                              ),
                              label: Text(
                                tr(
                                  context,
                                  signing == null
                                      ? 'Pair this node'
                                      : signing.centerUrl == null
                                      ? 'Connect signing center'
                                      : 'Manage network',
                                ),
                              ),
                            ),
                            TextButton.icon(
                              onPressed: widget.onOpenCenterAdmin,
                              icon: const Icon(
                                Icons.admin_panel_settings_outlined,
                                size: 16,
                              ),
                              label: Text(tr(context, 'Center administration')),
                            ),
                          ],
                        ),
                        ExpansionTile(
                          tilePadding: EdgeInsets.zero,
                          title: Text(tr(context, 'Advanced options')),
                          children: [
                            TextField(
                              controller: _trustedDirCtrl,
                              decoration: InputDecoration(
                                labelText: tr(
                                  context,
                                  'Trusted signing directory (absolute path)',
                                ),
                                hintText: desktopTrustedSigningDirectory(),
                              ),
                            ),
                            const SizedBox(height: 8),
                            OutlinedButton.icon(
                              onPressed: widget.busy
                                  ? null
                                  : () => widget.onDetectTrustedDir(
                                      _trustedDirCtrl.text.trim(),
                                    ),
                              icon: const Icon(Icons.search_rounded, size: 16),
                              label: Text(tr(context, 'Detect trusted node')),
                            ),
                          ],
                        ),
                      ],
                    ),
                  ),
                ),
              ],
            ),
          ],
        ),
      ],
    );
  }
}
