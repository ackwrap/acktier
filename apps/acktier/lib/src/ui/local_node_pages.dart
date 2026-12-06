import 'dart:async';

import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import '../services/daemon_service.dart';
import '../services/desktop_node_config.dart';
import '../services/local_node.dart';
import '../services/node_backend.dart';
import '../services/transport_listeners.dart';
import 'cockpit_widgets.dart';
import 'exit_no_fallback_dialog.dart';
import 'local_node_config_dialogs.dart';
import 'local_node_enrollment.dart';
import 'p2p_mesh_card.dart';
import 'shared.dart';
import 'theme.dart';
import 'transport_listeners_panel.dart';

export 'local_node_logs_view.dart';

part 'local_node_config_cards.dart';

/// Desktop configuration workspace matching the OpenWrt ConfigStudio layout
/// while adding desktop daemon IPC/service management and UI preferences.
class LocalNodeConfigTab extends StatefulWidget {
  const LocalNodeConfigTab({
    super.key,
    required this.apiUrl,
    required this.activeEndpoint,
    required this.isKernelIpc,
    required this.streamingActive,
    required this.serviceStatus,
    required this.executable,
    required this.trustedDir,
    required this.trustedIdentity,
    required this.status,
    required this.membershipLabel,
    required this.daemonState,
    required this.centerUrl,
    this.nodeKey,
    this.pendingApproval = false,
    this.transportListeners,
    this.nodeConfig = const DesktopNodeConfig(),
    this.appliedStartupConfig,
    this.liveApplyListeners = false,
    required this.canInstallService,
    required this.busy,
    required this.onApplyDaemonSettings,
    this.onNodeConfigChanged,
    this.onSaveNodeConfig,
    this.onToggleExitNoFallback,
    this.onToggleBlockDirectBypass,
    this.onTransportListenersSaved,
    this.onDeleteEnrollment,
    required this.onDetectTrustedDir,
    required this.onStartDaemon,
    required this.onRestartDaemon,
    required this.onServiceAction,
    required this.onFinishTrustedSetup,
    required this.onJoin,
    required this.onDisconnect,
    this.onOpenCenterAdmin,
    required this.onOpenTrustedNode,
    required this.onOpenTrustedPolicy,
    this.p2pBackend,
    this.onP2pChanged,
  });

  final String apiUrl;
  final String activeEndpoint;
  final bool isKernelIpc;
  final bool streamingActive;
  final DaemonServiceStatus? serviceStatus;
  final String executable;
  final String trustedDir;
  final TrustedNodeIdentity? trustedIdentity;
  final Json? status;
  final String membershipLabel;
  final String daemonState;
  final String? centerUrl;
  final String? nodeKey;
  final bool pendingApproval;
  final TransportListenerConfiguration? transportListeners;
  final DesktopNodeConfig nodeConfig;
  final DesktopNodeConfig? appliedStartupConfig;
  final bool liveApplyListeners;
  final bool canInstallService;
  final bool busy;
  final void Function(String apiUrl, String executable) onApplyDaemonSettings;
  final ValueChanged<DesktopNodeConfig>? onNodeConfigChanged;
  final Future<bool?> Function(DesktopNodeConfig)? onSaveNodeConfig;
  final Future<bool> Function(bool value)? onToggleExitNoFallback;
  final ValueChanged<bool>? onToggleBlockDirectBypass;
  final Future<bool?> Function()? onTransportListenersSaved;
  final Future<void> Function()? onDeleteEnrollment;
  final ValueChanged<String> onDetectTrustedDir;
  final VoidCallback? onStartDaemon;
  final VoidCallback? onRestartDaemon;
  final Future<void> Function(String action, String notice) onServiceAction;
  final VoidCallback? onFinishTrustedSetup;
  final Future<void> Function(Json upBody)? onJoin;
  final VoidCallback? onDisconnect;
  final VoidCallback? onOpenCenterAdmin;
  final ValueChanged<String> onOpenTrustedNode;
  final VoidCallback onOpenTrustedPolicy;
  final LocalNodeBackend? p2pBackend;
  final VoidCallback? onP2pChanged;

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
  late final _hostnameCtrl = TextEditingController(text: _initialHostname());
  late final _tlsCaCtrl = TextEditingController(
    text: widget.nodeConfig.tlsCaPath,
  );
  late final _ifNameCtrl = TextEditingController(
    text: widget.nodeConfig.ifName,
  );
  late final _mtuCtrl = TextEditingController(text: '${widget.nodeConfig.mtu}');
  late final _routesCtrl = TextEditingController(
    text: widget.nodeConfig.advertisedRoutes,
  );
  late final _maxRelayCtrl = TextEditingController(
    text: _formatMbps(widget.nodeConfig.maxRelayMbps),
  );
  late final _leaseTtlCtrl = TextEditingController(
    text: widget.nodeConfig.controlLeaseTtl,
  );

  late String _tunMode = widget.nodeConfig.tunMode;
  late String _exitForwarding = widget.nodeConfig.exitForwarding;
  late String _relayMode = widget.nodeConfig.relayMode;
  late bool _enableUpnp = widget.nodeConfig.enableUpnp;
  late bool _enableLanDiscovery = widget.nodeConfig.enableLanDiscovery;
  late bool _blockDirectBypass =
      widget.status?['blockDirectBypass'] as bool? ??
      widget.nodeConfig.blockDirectBypass;
  late bool _exitNoFallback = _effectiveExitNoFallback(widget.nodeConfig);
  late bool _canRelay = widget.nodeConfig.canRelay;

  String get _activeExitNode => '${widget.status?['exitNode'] ?? ''}'.trim();
  bool get _hasExitNode => _activeExitNode.isNotEmpty;
  bool _effectiveExitNoFallback(DesktopNodeConfig cfg) =>
      _hasExitNode &&
      (widget.status?['exitNoFallback'] as bool? ?? cfg.exitNoFallback);
  late bool _allowInsecureHttp = widget.nodeConfig.allowInsecureHttp;
  bool _syncingFromWidget = false;

  String _initialHostname() {
    final live = '${widget.status?['selfName'] ?? ''}'.trim();
    if (live.isNotEmpty) return live;
    return widget.nodeConfig.hostname;
  }

  String _formatMbps(double value) =>
      value == value.roundToDouble() ? '${value.toInt()}' : '$value';

  @override
  void initState() {
    super.initState();
    _serverCtrl.addListener(_onInputChanged);
    _authKeyCtrl.addListener(_onInputChanged);
    for (final ctrl in [
      _hostnameCtrl,
      _tlsCaCtrl,
      _ifNameCtrl,
      _mtuCtrl,
      _routesCtrl,
      _maxRelayCtrl,
      _leaseTtlCtrl,
    ]) {
      ctrl.addListener(_onConfigTextChanged);
    }
  }

  void _onInputChanged() {
    if (!_syncingFromWidget && mounted) setState(() {});
  }

  void _onConfigTextChanged() {
    if (_syncingFromWidget) return;
    _notifyGlobalConfig();
  }

  void _notifyGlobalConfig() {
    widget.onNodeConfigChanged?.call(_collectNodeConfig());
  }

  void _updateConfigOption(VoidCallback mutate) {
    setState(mutate);
    _notifyGlobalConfig();
  }

  @override
  void didUpdateWidget(LocalNodeConfigTab oldWidget) {
    super.didUpdateWidget(oldWidget);
    _syncingFromWidget = true;
    try {
      if (oldWidget.apiUrl != widget.apiUrl && _apiCtrl.text != widget.apiUrl) {
        _apiCtrl.text = widget.apiUrl;
      }
      if (oldWidget.executable != widget.executable &&
          _exeCtrl.text != widget.executable) {
        _exeCtrl.text = widget.executable;
      }
      if (oldWidget.trustedDir != widget.trustedDir &&
          _trustedDirCtrl.text != widget.trustedDir) {
        _trustedDirCtrl.text = widget.trustedDir;
      }
      final nextServer = widget.joinUrl;
      if (nextServer.isNotEmpty &&
          (_serverCtrl.text.isEmpty || _serverCtrl.text == oldWidget.joinUrl)) {
        _serverCtrl.text = nextServer;
      }
      final nextName = '${widget.status?['selfName'] ?? ''}'.trim();
      if (_hostnameCtrl.text.isEmpty && nextName.isNotEmpty) {
        _hostnameCtrl.text = nextName;
      }
      if (oldWidget.nodeConfig != widget.nodeConfig) {
        _applyNodeConfig(widget.nodeConfig);
      }
      if (oldWidget.nodeConfig != widget.nodeConfig ||
          oldWidget.status?['blockDirectBypass'] !=
              widget.status?['blockDirectBypass']) {
        _blockDirectBypass =
            widget.status?['blockDirectBypass'] as bool? ??
            widget.nodeConfig.blockDirectBypass;
      }
      final prevExit = '${oldWidget.status?['exitNode'] ?? ''}'.trim();
      if (prevExit != _activeExitNode ||
          oldWidget.status?['exitNoFallback'] !=
              widget.status?['exitNoFallback']) {
        _exitNoFallback = _effectiveExitNoFallback(widget.nodeConfig);
      }
    } finally {
      _syncingFromWidget = false;
    }
  }

  void _applyNodeConfig(DesktopNodeConfig cfg) {
    _syncingFromWidget = true;
    try {
      if (_tlsCaCtrl.text != cfg.tlsCaPath) _tlsCaCtrl.text = cfg.tlsCaPath;
      if (_ifNameCtrl.text != cfg.ifName) _ifNameCtrl.text = cfg.ifName;
      final mtuStr = '${cfg.mtu}';
      if (_mtuCtrl.text != mtuStr) _mtuCtrl.text = mtuStr;
      if (_routesCtrl.text != cfg.advertisedRoutes) {
        _routesCtrl.text = cfg.advertisedRoutes;
      }
      final mbpsStr = _formatMbps(cfg.maxRelayMbps);
      if (_maxRelayCtrl.text != mbpsStr) _maxRelayCtrl.text = mbpsStr;
      if (_leaseTtlCtrl.text != cfg.controlLeaseTtl) {
        _leaseTtlCtrl.text = cfg.controlLeaseTtl;
      }
      if (cfg.hostname.isNotEmpty && _hostnameCtrl.text.isEmpty) {
        _hostnameCtrl.text = cfg.hostname;
      }
      _tunMode = cfg.tunMode;
      _exitForwarding = cfg.exitForwarding;
      _relayMode = cfg.relayMode;
      _enableUpnp = cfg.enableUpnp;
      _enableLanDiscovery = cfg.enableLanDiscovery;
      _blockDirectBypass = cfg.blockDirectBypass;
      _exitNoFallback = _effectiveExitNoFallback(cfg);
      _canRelay = cfg.canRelay;
      _allowInsecureHttp = cfg.allowInsecureHttp;
    } finally {
      _syncingFromWidget = false;
    }
  }

  DesktopNodeConfig _collectNodeConfig() {
    final mtu = (int.tryParse(_mtuCtrl.text.trim()) ?? 1280).clamp(1280, 65535);
    final mbps = double.tryParse(_maxRelayCtrl.text.trim()) ?? 0;
    final ifName = _ifNameCtrl.text.trim();
    final lease = _leaseTtlCtrl.text.trim();
    return DesktopNodeConfig(
      tlsCaPath: _tlsCaCtrl.text.trim(),
      tunMode: _tunMode,
      ifName: ifName.isEmpty ? 'acktier0' : ifName,
      mtu: mtu,
      exitForwarding: _exitForwarding,
      enableUpnp: _enableUpnp,
      enableLanDiscovery: _enableLanDiscovery,
      blockDirectBypass: _blockDirectBypass,
      exitNoFallback: _hasExitNode && _exitNoFallback,
      allowInsecureHttp: _allowInsecureHttp,
      relayMode: _relayMode,
      canRelay: _canRelay,
      maxRelayMbps: mbps.isFinite && mbps >= 0 ? mbps : 0,
      controlLeaseTtl: lease.isEmpty ? '4h' : lease,
      advertisedRoutes: _routesCtrl.text.trim(),
      hostname: _hostnameCtrl.text.trim(),
      autoStartAfterApproval: widget.nodeConfig.autoStartAfterApproval,
    );
  }

  Future<void> _handleToggleExitNoFallback(bool next) async {
    if (!_hasExitNode) return;
    if (next) {
      final confirmed = await showExitNoFallbackConfirmDialog(
        context,
        exitNode: _activeExitNode,
      );
      if (!confirmed || !mounted) return;
    }
    if (widget.onToggleExitNoFallback != null) {
      final ok = await widget.onToggleExitNoFallback!(next);
      if (ok && mounted) {
        setState(() => _exitNoFallback = next);
      }
      return;
    }
    _updateConfigOption(() => _exitNoFallback = next);
  }

  Future<void> _saveNodeConfig({bool notify = true}) async {
    final cfg = _collectNodeConfig();
    final restarted = widget.onSaveNodeConfig == null
        ? false
        : await widget.onSaveNodeConfig!(cfg);
    if (notify && mounted && restarted != null) {
      showNotice(
        context,
        restarted
            ? 'Configuration saved and restarted.'
            : widget.status != null
            ? 'Configuration applied (no restart).'
            : 'Configuration saved',
      );
    }
  }

  Future<void> _exportConfig() async {
    final cfg = _collectNodeConfig();
    await exportDesktopConfigJson(context, {
      'serverUrl': _serverCtrl.text.trim(),
      'apiUrl': _apiCtrl.text.trim(),
      'executable': _exeCtrl.text.trim(),
      'trustedDir': _trustedDirCtrl.text.trim(),
      ...cfg.toJson(),
    });
  }

  Future<void> _importConfig() async {
    final data = await importDesktopConfigJson(context);
    if (data == null || !mounted) return;
    final cfg = DesktopNodeConfig.fromJson(data);
    setState(() {
      _applyNodeConfig(cfg);
      if (data['serverUrl'] case final String url when url.trim().isNotEmpty) {
        _serverCtrl.text = url.trim();
      }
      if (data['hostname'] case final String host when host.trim().isNotEmpty) {
        _hostnameCtrl.text = host.trim();
      }
      if (data['apiUrl'] case final String api) {
        _apiCtrl.text = api.trim();
      }
      if (data['executable'] case final String exe when exe.trim().isNotEmpty) {
        _exeCtrl.text = exe.trim();
      }
      if (data['trustedDir'] case final String dir when dir.trim().isNotEmpty) {
        _trustedDirCtrl.text = dir.trim();
      }
    });
    await widget.onSaveNodeConfig?.call(cfg);
    if (mounted) showNotice(context, 'Configuration imported');
  }

  Future<void> _confirmDeleteEnrollment() async {
    final delete = widget.onDeleteEnrollment;
    if (delete == null) return;
    final confirmed = await showDeleteEnrollmentDialog(context);
    if (!confirmed || !mounted) return;
    await delete();
  }

  @override
  void dispose() {
    _serverCtrl.removeListener(_onInputChanged);
    _authKeyCtrl.removeListener(_onInputChanged);
    for (final ctrl in [
      _hostnameCtrl,
      _tlsCaCtrl,
      _ifNameCtrl,
      _mtuCtrl,
      _routesCtrl,
      _maxRelayCtrl,
      _leaseTtlCtrl,
    ]) {
      ctrl.removeListener(_onConfigTextChanged);
    }
    _apiCtrl.dispose();
    _exeCtrl.dispose();
    _trustedDirCtrl.dispose();
    _serverCtrl.dispose();
    _authKeyCtrl.dispose();
    _hostnameCtrl.dispose();
    _tlsCaCtrl.dispose();
    _ifNameCtrl.dispose();
    _mtuCtrl.dispose();
    _routesCtrl.dispose();
    _maxRelayCtrl.dispose();
    _leaseTtlCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final authorized = hasCenterAuthorization(widget.status);
    final serviceInstalled = widget.serviceStatus?.installed == true;
    final canChangeService =
        !widget.busy && (serviceInstalled || widget.canInstallService);
    final signing = widget.trustedIdentity;
    final useSigningCenter = signing?.usesCenter(widget.joinUrl) == true;
    final blankCode = _authKeyCtrl.text.trim().isEmpty;
    final blockedPlainHttp =
        !useSigningCenter &&
        !_allowInsecureHttp &&
        isNonLoopbackPlainHttpUrl(_serverCtrl.text);
    final nodeKey = widget.nodeKey;

    return AppPage.workbench(
      children: [
        if (widget.transportListeners case final listeners?)
          TransportListenersPanel(
            configuration: listeners,
            status: widget.status,
            onSaved: widget.onTransportListenersSaved,
            liveApply: widget.liveApplyListeners,
          ),
        if (widget.p2pBackend case final p2p?)
          DecentralizedMeshCard(
            backend: p2p,
            status: widget.status,
            initialHostname: _hostnameCtrl.text.trim(),
            busy: widget.busy,
            onStatusChanged: widget.onP2pChanged,
          ),
        // Row 1: Control plane & identity | TUN & routing
        CockpitResponsiveGrid(
          minItemWidth: 380,
          maxColumns: 2,
          equalHeight: true,
          children: [
            CockpitSectionCard(
              padding: const EdgeInsets.all(20),
              spacing: 12,
              icon: Icons.bolt_rounded,
              title: 'Control plane & identity',
              trailing: CockpitStatusPill(
                label: tr(context, widget.membershipLabel),
                tone: authorized
                    ? PillTone.ok
                    : (widget.pendingApproval
                          ? PillTone.warn
                          : PillTone.neutral),
                dot: true,
                compact: true,
              ),
              children: [
                if (widget.pendingApproval)
                  CockpitNoticeBanner(
                    tone: PillTone.warn,
                    message: tr(
                      context,
                      'Waiting for administrator approval — AckTier will verify authorization, start acktierd, and connect automatically once approved.',
                    ),
                  ),
                if (blockedPlainHttp)
                  CockpitNoticeBanner(
                    tone: PillTone.warn,
                    message: tr(
                      context,
                      'Plaintext HTTP requires enabling "Allow plaintext HTTP (lab only)" in Config.',
                    ),
                  ),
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
                  ),
                if (!useSigningCenter)
                  Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    spacing: 10,
                    children: [
                      Expanded(
                        child: CockpitField(
                          controller: _serverCtrl,
                          monospace: true,
                          label: tr(context, 'Node control URL'),
                          hint: 'https://mesh.example.com:8443',
                        ),
                      ),
                      Expanded(
                        child: CockpitField(
                          controller: _hostnameCtrl,
                          label: tr(context, 'Hostname (optional)'),
                          hint: 'node-01',
                        ),
                      ),
                    ],
                  )
                else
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
                        child: CockpitField(
                          controller: _tlsCaCtrl,
                          monospace: true,
                          label: tr(context, 'Custom Root CA path (optional)'),
                          hint: '/path/to/ca.pem',
                        ),
                      ),
                    ],
                  ),
                if (!useSigningCenter) ...[
                  Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    spacing: 10,
                    children: [
                      Expanded(
                        child: LocalNodeEnrollmentCodeField(
                          controller: _authKeyCtrl,
                        ),
                      ),
                      Expanded(
                        child: CockpitField(
                          controller: _tlsCaCtrl,
                          monospace: true,
                          label: tr(context, 'Custom Root CA path (optional)'),
                          hint: '/path/to/ca.pem',
                        ),
                      ),
                    ],
                  ),
                ],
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
                          : (useSigningCenter
                                    ? widget.onFinishTrustedSetup
                                    : null) ??
                                (widget.onJoin == null
                                    ? null
                                    : () {
                                        final targetUrl = useSigningCenter
                                            ? widget.joinUrl
                                            : _serverCtrl.text.trim();
                                        if (!_allowInsecureHttp &&
                                            isNonLoopbackPlainHttpUrl(
                                              targetUrl,
                                            )) {
                                          showNotice(
                                            context,
                                            'Plaintext HTTP requires enabling "Allow plaintext HTTP (lab only)" in Config.',
                                          );
                                          return;
                                        }
                                        _notifyGlobalConfig();
                                        final routes = _routesCtrl.text
                                            .split(RegExp(r'[,;\n]+'))
                                            .map((s) => s.trim())
                                            .where((s) => s.isNotEmpty)
                                            .toList();
                                        final maxRelay =
                                            double.tryParse(
                                              _maxRelayCtrl.text.trim(),
                                            ) ??
                                            0;
                                        widget.onJoin!({
                                          'serverUrl': targetUrl,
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
                                          if (maxRelay > 0)
                                            'maxRelayMbps': maxRelay,
                                          if (_allowInsecureHttp)
                                            'allowInsecureHttp': true,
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
            CockpitSectionCard(
              padding: const EdgeInsets.all(20),
              spacing: 12,
              icon: Icons.route_rounded,
              title: 'TUN & routing',
              children: [
                Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  spacing: 10,
                  children: [
                    Expanded(
                      child: CockpitSelectField<String>(
                        value: _tunMode,
                        label: tr(context, 'TUN device mode'),
                        items: const [
                          DropdownMenuItem(value: 'auto', child: Text('auto')),
                          DropdownMenuItem(value: 'os', child: Text('os')),
                          DropdownMenuItem(
                            value: 'memory',
                            child: Text('memory'),
                          ),
                        ],
                        onChanged: (v) {
                          if (v != null) {
                            _updateConfigOption(() => _tunMode = v);
                          }
                        },
                      ),
                    ),
                    Expanded(
                      child: CockpitField(
                        controller: _ifNameCtrl,
                        monospace: true,
                        label: tr(context, 'TUN interface name'),
                        hint: 'acktier0',
                      ),
                    ),
                  ],
                ),
                Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  spacing: 10,
                  children: [
                    Expanded(
                      child: CockpitField(
                        controller: _mtuCtrl,
                        monospace: true,
                        keyboardType: TextInputType.number,
                        label: tr(context, 'Tunnel MTU (1280 to 65535)'),
                        hint: '1280',
                      ),
                    ),
                    Expanded(
                      child: CockpitSelectField<String>(
                        value: _exitForwarding,
                        label: tr(context, 'Gateway forwarding mode'),
                        items: const [
                          DropdownMenuItem(value: 'auto', child: Text('auto')),
                          DropdownMenuItem(
                            value: 'userspace',
                            child: Text('userspace'),
                          ),
                          DropdownMenuItem(
                            value: 'kernel',
                            child: Text('kernel'),
                          ),
                        ],
                        onChanged: (v) {
                          if (v != null) {
                            _updateConfigOption(() => _exitForwarding = v);
                          }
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
                ButtonRow(
                  children: [
                    CockpitActionButton(
                      label: tr(
                        context,
                        widget.onRestartDaemon != null &&
                                _collectNodeConfig().requiresDaemonRestart(
                                  widget.appliedStartupConfig ??
                                      widget.nodeConfig,
                                )
                            ? 'Save & restart'
                            : widget.status != null
                            ? 'Save & apply'
                            : 'Save settings',
                      ),
                      icon: Icons.check_rounded,
                      onPressed: widget.busy
                          ? null
                          : () => unawaited(_saveNodeConfig()),
                    ),
                  ],
                ),
              ],
            ),
          ],
        ),
        // Row 2: Full-width Feature toggles
        CockpitSectionCard(
          padding: const EdgeInsets.all(20),
          spacing: 12,
          icon: Icons.toggle_on_outlined,
          title: 'Feature toggles',
          children: [
            CockpitResponsiveGrid(
              minItemWidth: 240,
              maxColumns: 4,
              children: [
                CockpitSwitchTile(
                  title: tr(context, 'Enable UPnP / NAT-PMP mapping'),
                  value: _enableUpnp,
                  onChanged: (v) => _updateConfigOption(() => _enableUpnp = v),
                ),
                CockpitSwitchTile(
                  title: tr(context, 'Enable LAN L2 peer discovery'),
                  value: _enableLanDiscovery,
                  onChanged: (v) =>
                      _updateConfigOption(() => _enableLanDiscovery = v),
                ),
                CockpitSwitchTile(
                  title: tr(context, 'Relay-capable'),
                  value: _canRelay,
                  onChanged: (v) => _updateConfigOption(() => _canRelay = v),
                ),
                CockpitSwitchTile(
                  title: tr(context, 'Block direct bypass (keep LAN)'),
                  value: _blockDirectBypass,
                  onChanged: widget.busy
                      ? null
                      : widget.onToggleBlockDirectBypass ??
                            (v) => _updateConfigOption(
                              () => _blockDirectBypass = v,
                            ),
                ),
                CockpitSwitchTile(
                  title: tr(context, 'Block fallback to direct Internet'),
                  subtitle: tr(
                    context,
                    !_hasExitNode
                        ? 'Available only when a global exit node is selected'
                        : _exitNoFallback
                        ? 'Active: drops direct public traffic on exit failure'
                        : 'Drop direct public traffic if the exit node or relay fails',
                  ),
                  value: _hasExitNode && _exitNoFallback,
                  onChanged: (!_hasExitNode || widget.busy)
                      ? null
                      : (v) => unawaited(_handleToggleExitNoFallback(v)),
                ),
                CockpitSwitchTile(
                  title: tr(context, 'Allow plaintext HTTP (lab only)'),
                  value: _allowInsecureHttp,
                  onChanged: (v) =>
                      _updateConfigOption(() => _allowInsecureHttp = v),
                ),
              ],
            ),
          ],
        ),
        // Row 3: Peer relay & lease + Interface preferences | Configuration operations
        CockpitResponsiveGrid(
          minItemWidth: 380,
          maxColumns: 2,
          equalHeight: true,
          children: [
            CockpitSectionCard(
              padding: const EdgeInsets.all(20),
              spacing: 12,
              icon: Icons.hub_outlined,
              title: 'Peer relay & lease',
              children: [
                Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  spacing: 10,
                  children: [
                    Expanded(
                      child: CockpitSelectField<String>(
                        value: _relayMode,
                        label: tr(context, 'Peer relay mode'),
                        items: const [
                          DropdownMenuItem(value: 'auto', child: Text('auto')),
                          DropdownMenuItem(value: 'on', child: Text('on')),
                          DropdownMenuItem(value: 'off', child: Text('off')),
                        ],
                        onChanged: (v) {
                          if (v != null) {
                            _updateConfigOption(() => _relayMode = v);
                          }
                        },
                      ),
                    ),
                    Expanded(
                      child: CockpitField(
                        controller: _maxRelayCtrl,
                        monospace: true,
                        keyboardType: TextInputType.number,
                        label: tr(context, 'Relay limit (Mbps, 0 = unlimited)'),
                        hint: '0',
                      ),
                    ),
                    Expanded(
                      child: CockpitField(
                        controller: _leaseTtlCtrl,
                        monospace: true,
                        label: tr(context, 'Offline NetMap lease TTL'),
                        hint: '4h',
                      ),
                    ),
                  ],
                ),
                const Divider(height: 8),
                const CockpitPreferencesSection(),
              ],
            ),
            _buildConfigOperationsCard(context, p, signing),
          ],
        ),
        // Row 4: Full-width compact Local daemon & OS service
        _buildDaemonServiceCard(context, p, serviceInstalled, canChangeService),
      ],
    );
  }
}
