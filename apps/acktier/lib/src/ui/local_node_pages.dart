import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import '../services/daemon_service.dart';
import '../services/enrollment_trust.dart';
import '../services/invite_bundle.dart';
import '../services/local_node.dart';
import '../services/transport_listeners.dart';
import 'cockpit_widgets.dart';
import 'local_node_enrollment.dart';
import 'local_node_trust_import.dart';
import 'shared.dart';
import 'theme.dart';
import 'transport_listeners_panel.dart';

export 'local_node_logs_view.dart';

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
    this.nodeKey,
    this.pendingApproval = false,
    this.transportListeners,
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
  final String? nodeKey;
  final bool pendingApproval;
  final TransportListenerConfiguration? transportListeners;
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
  void initState() {
    super.initState();
    _authKeyCtrl.addListener(_onAuthChanged);
  }

  void _onAuthChanged() {
    if (mounted) setState(() {});
  }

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
    _authKeyCtrl.removeListener(_onAuthChanged);
    _apiCtrl.dispose();
    _exeCtrl.dispose();
    _trustedDirCtrl.dispose();
    _serverCtrl.dispose();
    _authKeyCtrl.dispose();
    _hostnameCtrl.dispose();
    _routesCtrl.dispose();
    super.dispose();
  }

  Future<void> _smartPaste(String raw) => applySmartJoinText(
    context,
    raw,
    executable: widget.executable,
    trustStore: widget.trustStore,
    authKeyController: _authKeyCtrl,
    serverController: _serverCtrl,
  );

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final authorized = hasCenterAuthorization(widget.status);
    final signing = widget.trustedIdentity;
    final useSigningCenter = signing?.usesCenter(widget.joinUrl) == true;
    final embeddedTrust = hasEmbeddedTrustSuffix(_authKeyCtrl.text);
    final blankCode = _authKeyCtrl.text.trim().isEmpty;
    final nodeKey = widget.nodeKey;
    final serviceInstalled = widget.serviceStatus?.installed == true;
    final canChangeService = serviceInstalled
        ? !widget.busy
        : widget.canInstallService;

    return AppPage.workbench(
      children: [
        if (widget.transportListeners case final listeners?)
          TransportListenersPanel(
            configuration: listeners,
            status: widget.status,
          ),
        CockpitResponsiveGrid(
          minItemWidth: 360,
          maxColumns: 2,
          children: [
            CockpitSectionCard(
              padding: const EdgeInsets.all(20),
              spacing: 13,
              icon: Icons.bolt_rounded,
              title: signing == null
                  ? 'Join or update node'
                  : 'Local network node',
              subtitle: signing == null
                  ? 'Join a center before starting acktierd or viewing network data.'
                  : 'This device connects using its own network identity.',
              trailing: Wrap(
                spacing: 8,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  if (!useSigningCenter)
                    OutlinedButton.icon(
                      onPressed: widget.busy
                          ? null
                          : () async {
                              final clip = await Clipboard.getData(
                                Clipboard.kTextPlain,
                              );
                              final text = clip?.text?.trim() ?? '';
                              if (text.isEmpty || !mounted) return;
                              await _smartPaste(text);
                            },
                      style: compactCockpitButtonStyle(context),
                      icon: const Icon(
                        Icons.content_paste_go_rounded,
                        size: 15,
                      ),
                      label: Text(tr(context, 'Paste invite')),
                    ),
                  CockpitStatusPill(
                    label: tr(context, widget.membershipLabel),
                    tone: authorized ? PillTone.ok : PillTone.neutral,
                    dot: true,
                    compact: true,
                  ),
                ],
              ),
              children: [
                if (nodeKey != null && nodeKey.isNotEmpty)
                  DevicePublicKeyBanner(
                    nodeKey: nodeKey,
                    highlight: widget.pendingApproval,
                  ),
                if (useSigningCenter)
                  CockpitInsetBox(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 12,
                      vertical: 9,
                    ),
                    child: CockpitMetaRow(
                      label: 'Signing center',
                      value: widget.joinUrl,
                      monospace: true,
                      copyable: true,
                    ),
                  )
                else ...[
                  if (widget.centerUrl != null && widget.centerUrl!.isNotEmpty)
                    CockpitInsetBox(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 12,
                        vertical: 9,
                      ),
                      child: CockpitMetaRow(
                        label: 'Saved center URL',
                        value: widget.centerUrl!,
                        monospace: true,
                        copyable: true,
                      ),
                    ),
                  CockpitField(
                    controller: _serverCtrl,
                    monospace: true,
                    label: tr(context, 'Node control URL'),
                    hint: 'https://mesh.example.com:8443',
                    prefixIcon: const Icon(Icons.dns_outlined, size: 17),
                  ),
                ],
                if (!useSigningCenter) ...[
                  LocalNodeEnrollmentCodeField(
                    controller: _authKeyCtrl,
                    onSmartPaste: _smartPaste,
                  ),
                  if (!embeddedTrust)
                    LocalNodeTrustFileOption(
                      executable: widget.executable,
                      store: widget.trustStore,
                    ),
                ],
                Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  spacing: 10,
                  children: [
                    Expanded(
                      child: CockpitField(
                        controller: _hostnameCtrl,
                        label: tr(context, 'Hostname (optional)'),
                        hint: 'node-01',
                      ),
                    ),
                    Expanded(
                      child: CockpitSelectField<String>(
                        value: _relayMode,
                        label: tr(context, 'Relay mode'),
                        items: const [
                          DropdownMenuItem(value: 'auto', child: Text('Auto')),
                          DropdownMenuItem(value: 'on', child: Text('On')),
                          DropdownMenuItem(value: 'off', child: Text('Off')),
                        ],
                        onChanged: (v) {
                          if (v != null) setState(() => _relayMode = v);
                        },
                      ),
                    ),
                  ],
                ),
                CockpitField(
                  controller: _routesCtrl,
                  monospace: true,
                  label: tr(context, 'Advertised routes (CIDR)'),
                  hint: '192.168.1.0/24, 0.0.0.0/0',
                ),
                CockpitSwitchTile(
                  title: tr(context, 'Relay-capable'),
                  value: _canRelay,
                  onChanged: (v) => setState(() => _canRelay = v),
                ),
                ButtonRow(
                  children: [
                    CockpitActionButton(
                      label: tr(
                        context,
                        widget.pendingApproval && blankCode
                            ? 'Retry enrollment'
                            : !useSigningCenter && blankCode
                            ? 'Submit join request'
                            : 'Join network',
                      ),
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
                                            'authKey': _authKeyCtrl.text.trim(),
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
            Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 14,
              children: [
                CockpitSectionCard(
                  padding: const EdgeInsets.all(20),
                  spacing: 12,
                  icon: Icons.terminal_rounded,
                  title: 'Local daemon & OS service',
                  subtitle:
                      'Communicates over OS-kernel Named Pipe / Unix Domain Socket with real-time event streaming.',
                  trailing: CockpitStatusPill(
                    label: tr(
                      context,
                      widget.isKernelIpc ? 'Kernel IPC' : 'Loopback HTTP',
                    ),
                    tone: widget.isKernelIpc ? PillTone.ok : PillTone.info,
                    dot: widget.streamingActive,
                    compact: true,
                  ),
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
                                        serviceInstalled
                                            ? 'uninstall'
                                            : 'install',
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
                                  style: compactCockpitButtonStyle(context),
                                  icon: const Icon(Icons.stop_rounded, size: 16),
                                  label: Text(tr(context, 'Stop service')),
                                ),
                              OutlinedButton.icon(
                                onPressed: widget.onRestartDaemon,
                                style: compactCockpitButtonStyle(context),
                                icon: const Icon(
                                  Icons.restart_alt_rounded,
                                  size: 16,
                                ),
                                label: Text(tr(context, 'Restart acktierd')),
                              ),
                            ],
                          ),
                        ],
                      ),
                    ),
                    CockpitField(
                      controller: _apiCtrl,
                      monospace: true,
                      label: tr(
                        context,
                        'IPC endpoint override (blank = auto)',
                      ),
                      hint: widget.activeEndpoint,
                    ),
                    CockpitField(
                      controller: _exeCtrl,
                      monospace: true,
                      label: tr(context, 'acktierd executable'),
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
                CockpitSectionCard(
                  padding: const EdgeInsets.all(20),
                  spacing: 12,
                  children: [
                    const CockpitPreferencesSection(),
                    const Divider(height: 8),
                    CockpitOwnershipSection(
                      signing: signing,
                      busy: widget.busy,
                      primaryPairAction: false,
                      onPairOrManage: signing?.centerUrl != null
                          ? widget.onOpenTrustedPolicy
                          : () => widget.onOpenTrustedNode(
                              _serverCtrl.text.trim(),
                            ),
                      onOpenCenterAdmin: widget.onOpenCenterAdmin,
                      trustedDirController: _trustedDirCtrl,
                      trustedDirHint: desktopTrustedSigningDirectory(),
                      onDetectTrustedDir: widget.onDetectTrustedDir,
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
}
