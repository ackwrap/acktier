import 'dart:async';
import 'dart:convert';

import 'package:file_selector/file_selector.dart';
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import '../services/enrollment_trust.dart';
import '../services/invite_bundle.dart';
import '../services/local_node.dart';
import '../services/node_backend.dart';
import '../services/transport_listeners.dart';
import '../services/trusted_backend.dart';
import 'cockpit_controls.dart';
import 'cockpit_widgets.dart';
import 'desktop_pages.dart';
import 'local_node_enrollment.dart';
import 'mobile_node_overview.dart';
import 'mobile_node_tabs.dart';
import 'p2p_mesh_card.dart';
import 'shared.dart';
import 'theme.dart';
import 'trusted_acl_studio.dart';

class MobileNodePage extends StatefulWidget {
  const MobileNodePage({
    super.key,
    required this.backend,
    this.vpn,
    this.capabilities = const {NodeCapability.nodes},
    this.showExitInfo = true,
    this.topologyBuilder,
    this.policyBuilder,
    this.configBuilder,
    this.transportListeners,
    this.logsBuilder,
    this.showAppPreferences = false,
    this.showCenterAdministration = false,
  });

  final MobileNodeBackend backend;
  final MobileVpnControl? vpn;
  final Set<NodeCapability> capabilities;
  final bool showExitInfo;
  final Widget Function(BuildContext context, Json? status)? topologyBuilder;
  final Widget Function(BuildContext context, Json? status)? policyBuilder;
  final Widget Function(BuildContext context, Json? status)? configBuilder;
  final TransportListenerConfiguration? transportListeners;
  final Widget Function(BuildContext context, Json? status)? logsBuilder;
  final bool showAppPreferences;
  final bool showCenterAdministration;

  @override
  State<MobileNodePage> createState() => _MobileNodePageState();
}

class _MobileNodePageState extends State<MobileNodePage>
    with WidgetsBindingObserver {
  MobileNodeBackend get _bridge => widget.backend;
  bool _has(NodeCapability capability) =>
      widget.capabilities.contains(capability);

  final _form = GlobalKey<FormState>();
  final _server = TextEditingController();
  final _code = TextEditingController();
  final _hostname = TextEditingController();
  Json? _status;
  Json? _trustedSnapshot;
  TrustedNodeIdentity? _trustedOverride;
  MobileTrustedNode? _policyDriver;
  Object? _failure;
  Timer? _poll;
  bool _busy = false;
  bool _refreshing = false;
  bool _preferencesApplied = false;
  int _statusRequest = 0;
  int _pollTicks = 0;
  String _tab = 'Overview';

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _code.addListener(_onCodeChanged);
    _resumePolling();
  }

  @override
  void didUpdateWidget(MobileNodePage oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.backend == widget.backend) return;
    _statusRequest++;
    _status = null;
    _trustedSnapshot = null;
    _trustedOverride = null;
    _failure = null;
    _busy = false;
    _refreshing = false;
    _preferencesApplied = false;
    _tab = 'Overview';
    _server.clear();
    _code.clear();
    _hostname.clear();
    _resumePolling();
  }

  void _onCodeChanged() {
    if (mounted) setState(() {});
  }

  // A status refresh must not replace the signer while a policy dialog is open.
  MobileTrustedNode? _driverFor(TrustedNodeIdentity? trusted) {
    if (trusted == null || trusted.centerUrl == null) {
      _policyDriver = null;
      return null;
    }
    final center = centerOrigin(trusted.centerUrl!);
    final current = _policyDriver;
    if (current != null &&
        current.bridge == _bridge &&
        current.center == center &&
        current.directory == trusted.directory) {
      return current;
    }
    return _policyDriver = MobileTrustedNode(
      bridge: _bridge,
      center: center,
      directory: trusted.directory,
    );
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _poll?.cancel();
    _code.removeListener(_onCodeChanged);
    _server.dispose();
    _code.dispose();
    _hostname.dispose();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed) {
      _resumePolling();
    } else {
      _poll?.cancel();
    }
  }

  void _resumePolling() {
    _poll?.cancel();
    unawaited(_refresh());
    _poll = Timer.periodic(const Duration(seconds: 2), (_) {
      if (!(ModalRoute.of(context)?.isCurrent ?? true)) return;
      _pollTicks++;
      if (_has(NodeCapability.enrollment) &&
          _pollTicks % 3 == 0 &&
          _status?['pending'] == true &&
          _status?['running'] != true &&
          !_busy &&
          !_refreshing) {
        final savedServer = (_status?['serverUrl'] as String? ?? '').trim();
        if (savedServer.isNotEmpty) {
          unawaited(_silentCheckPendingApproval(savedServer));
          return;
        }
      }
      unawaited(_refresh());
    });
  }

  Future<Json?> _call(String command, [Object? arguments]) =>
      _bridge.invokeStatus(command, arguments);

  Future<void> _silentCheckPendingApproval(String serverUrl) async {
    if (_busy || _refreshing) return;
    final backend = _bridge;
    _refreshing = true;
    final request = _statusRequest;
    try {
      final status = await _call('join', {
        'serverUrl': serverUrl,
        'authKey': '',
        'hostname': '',
      });
      if (status != null && mounted && request == _statusRequest) {
        final wasReady = _status?['ready'] == true;
        _accept(status);
        if (!wasReady && status['ready'] == true && mounted) {
          showNotice(context, 'Center enrollment confirmed');
        }
      }
    } on Object {
      // Remain in pending state cleanly.
    } finally {
      if (_bridge == backend) _refreshing = false;
    }
  }

  void _accept(Json status) {
    if (!mounted) return;
    final server = status['serverUrl'] as String?;
    if (server != null && _status == null && _server.text.isEmpty) {
      _server.text = server;
    }
    if (widget.showAppPreferences &&
        !_preferencesApplied &&
        status['preferences'] is Json) {
      _preferencesApplied = true;
      final prefs = status['preferences'] as Json;
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (!mounted) return;
        final app = AppAppearance.maybeOf(context);
        if (app == null) return;
        if (prefs['language'] case final String lang
            when lang == 'zh' || lang == 'en') {
          app.setLocale(Locale(lang));
        }
        if (prefs['themeMode'] case final String mode) {
          app.setTheme(switch (mode) {
            'light' => ThemeMode.light,
            'dark' => ThemeMode.dark,
            _ => ThemeMode.system,
          });
        }
      });
    }
    setState(() {
      _status = status;
      final signer = status['trusted'];
      _trustedSnapshot = signer is Json && signer['paired'] == true
          ? signer
          : null;
      _trustedOverride = null;
    });
  }

  Future<void> _refresh() async {
    if (_busy || _refreshing) return;
    final backend = _bridge;
    _refreshing = true;
    final request = _statusRequest;
    try {
      final status = await _call('status');
      if (status != null && request == _statusRequest) _accept(status);
    } on Object catch (error) {
      if (mounted && request == _statusRequest) {
        setState(() {
          _status = null;
          _failure = error;
        });
      }
    } finally {
      if (_bridge == backend) _refreshing = false;
    }
  }

  Future<void> _run(Future<Json?> Function() action) async {
    if (_busy) return;
    final request = ++_statusRequest;
    final backend = _bridge;
    setState(() {
      _busy = true;
      _failure = null;
    });
    try {
      final result = await action();
      if (!mounted || request != _statusRequest) return;
      final status = result ?? await backend.invokeStatus('status');
      if (status != null && request == _statusRequest) _accept(status);
    } on Object catch (error) {
      if (mounted && request == _statusRequest) {
        setState(() => _failure = error);
      }
    } finally {
      if (mounted && request == _statusRequest) setState(() => _busy = false);
    }
  }

  void _join() {
    if (!_form.currentState!.validate()) return;
    unawaited(
      _run(() async {
        final result = await _call('join', {
          'serverUrl': _server.text.trim(),
          'authKey': _code.text.trim(),
          'hostname': _hostname.text.trim(),
        });
        if (mounted) _code.clear();
        return result;
      }),
    );
  }

  Future<Json?> _chooseTrust() async {
    final file = await openFile(
      acceptedTypeGroups: const [
        XTypeGroup(
          label: 'JSON',
          extensions: ['json'],
          uniformTypeIdentifiers: ['public.json'],
        ),
      ],
    );
    if (file == null) return null;
    if (await file.length() > maxTrustDocumentBytes) {
      throw const AppFailure('enrollment_trust_import_failed');
    }
    final bytes = await file.readAsBytes();
    if (bytes.length > maxTrustDocumentBytes) {
      throw const AppFailure('enrollment_trust_import_failed');
    }
    return _call('importTrust', utf8.decode(bytes, allowMalformed: false));
  }

  Future<void> _pasteTrustFromClipboard() async {
    final clip = await Clipboard.getData(Clipboard.kTextPlain);
    final raw = clip?.text?.trim() ?? '';
    if (raw.isEmpty || !mounted) return;
    final parsed = parseSmartJoinInput(raw);
    await _run(() => _call('importTrust', parsed.trustJson ?? raw));
  }

  Future<void> _handleSmartPaste(String raw) async {
    final parsed = parseSmartJoinInput(raw);
    if (parsed.isEmpty) {
      showNotice(context, 'Invalid enrollment details');
      return;
    }
    await _run(() async {
      final trust = _has(NodeCapability.trustImport) ? parsed.trustJson : null;
      final status = trust == null
          ? _status
          : await _call('importTrust', trust);
      if (!mounted) return status;
      if (parsed.serverUrl case final server?) _server.text = server;
      if (parsed.authKey case final key?) _code.text = key;
      showNotice(
        context,
        trust != null
            ? 'Invite applied (URL, code & trust)'
            : 'Pasted enrollment details',
      );
      return status;
    });
  }

  Future<void> _persistMobilePrefs({
    String? language,
    String? themeMode,
  }) async {
    try {
      final prefs = _status?['preferences'] as Json? ?? const {};
      await _bridge.rpc('savePreferences', {
        'preferences': {
          'language': language ?? prefs['language'],
          'themeMode': themeMode ?? prefs['themeMode'],
        },
      });
    } on Object {
      // Optional persistence on mock/test channels.
    }
  }

  TrustedNodeIdentity? get _trustedIdentity {
    if (_trustedOverride != null) return _trustedOverride;
    final snapshot = _trustedSnapshot;
    return snapshot == null ? null : trustedIdentityFromMobileJson(snapshot);
  }

  Future<void> _useTrustedIdentity(
    TrustedNodeIdentity identity,
    String tab,
  ) async {
    _statusRequest++;
    setState(() {
      _trustedOverride = identity;
      _tab = tab;
    });
    await _refresh();
    if (!mounted) return;
    final failure = identity.localEnrollmentFailure;
    showNotice(
      context,
      failure == null
          ? 'Node paired'
          : '${tr(context, 'Node paired; local enrollment is incomplete.')} ${describeFailure(context, failure)}',
    );
  }

  Future<void> _openTrustedPairing() async {
    final existing = _trustedIdentity;
    final initialUrl =
        existing?.centerUrl ??
        (_server.text.trim().isNotEmpty
            ? _server.text.trim()
            : (_status?['serverUrl'] as String? ?? ''));
    final identity = await Navigator.of(context).push<TrustedNodeIdentity>(
      MaterialPageRoute(
        builder: (_) => DesktopConnection(
          trusted: true,
          nodeControlUrl: initialUrl,
          mobileBridge: _bridge,
          recoverTrustedConnection:
              existing != null && existing.centerUrl == null,
        ),
      ),
    );
    if (mounted && identity != null) {
      await _useTrustedIdentity(identity, 'Policy');
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final status = _status;
    final connected =
        status?['connected'] == true && status?['authorized'] == true;
    final running = status?['running'] == true;
    final starting = status?['starting'] == true;
    final ready = status?['ready'] == true;
    final config = status?['interface'] as Json?;
    final nodeStatus = connected ? (status?['nodeStatus'] as Json?) : null;
    final trustedJson = _trustedSnapshot;
    final trusted = _has(NodeCapability.trustedPolicy)
        ? _trustedIdentity
        : null;
    final nodeKey = status?['nodeKey'] as String?;
    final driver = _driverFor(trusted);

    final showPolicy = widget.policyBuilder != null || trusted != null;
    final tabLabels = <({String label, IconData icon})>[
      (label: 'Overview', icon: Icons.dashboard_outlined),
      if (widget.topologyBuilder != null)
        (label: 'Network topology', icon: Icons.hub_outlined),
      if (_has(NodeCapability.nodes))
        (label: 'Nodes', icon: Icons.devices_outlined),
      if (showPolicy) (label: 'Policy', icon: Icons.policy_outlined),
      if (supportsNodeDiagnostics(widget.capabilities))
        (label: 'Diagnostics', icon: Icons.radar_rounded),
      if (_has(NodeCapability.configuration) ||
          widget.configBuilder != null ||
          widget.transportListeners != null)
        (label: 'Config', icon: Icons.tune_rounded),
      if (widget.logsBuilder != null)
        (label: 'Logs', icon: Icons.terminal_rounded),
    ];
    final safeIndex = tabLabels
        .indexWhere((item) => item.label == _tab)
        .clamp(0, tabLabels.length - 1);

    Widget pageFor(String name) => switch (name) {
      'Network topology' => Builder(
        builder: (context) => widget.topologyBuilder!(context, nodeStatus),
      ),
      'Nodes' => MobilePeersTab(
        authorized: connected,
        showExitInfo: widget.showExitInfo,
        nodeStatus: nodeStatus,
        bridge: _bridge,
        capabilities: widget.capabilities,
        onRefresh: _refresh,
        onOpenPolicy: showPolicy ? () => setState(() => _tab = 'Policy') : null,
      ),
      'Policy' when widget.policyBuilder != null => Builder(
        builder: (context) => widget.policyBuilder!(context, nodeStatus),
      ),
      'Policy' => TrustedAclStudio(
        identity: trusted!,
        showExitInfo: widget.showExitInfo,
        centerUrl: trusted.centerUrl,
        driver: driver,
        status: trusted.usesCenter(status?['serverUrl'] as String?)
            ? nodeStatus
            : null,
        initialPolicy: trustedJson?['policy'] as Json?,
        visible: _tab == 'Policy',
        onConnectCenter: _openTrustedPairing,
        onPolicyPublished: () => unawaited(_refresh()),
      ),
      'Diagnostics' => MobileDiagnosticsTab(
        authorized: connected,
        nodeStatus: nodeStatus,
        bridge: _bridge,
        capabilities: widget.capabilities,
        onRefresh: _refresh,
      ),
      'Config' when widget.configBuilder != null => Builder(
        builder: (context) => widget.configBuilder!(context, nodeStatus),
      ),
      'Config' => MobileConfigTab(
        busy: _busy,
        transportListeners: widget.transportListeners,
        nodeStatus: status?['nodeStatus'] as Json?,
        ready:
            ready &&
            trusted?.usesCenter(status?['serverUrl'] as String?) == true,
        running: running || starting,
        nodeKey: nodeKey,
        trusted: trusted,
        trustJson: trusted == null
            ? null
            : trustedJson?['trustJson'] as String?,
        failure: _failure,
        showAppPreferences: widget.showAppPreferences,
        onShowNodeKey: !_has(NodeCapability.deviceKey)
            ? null
            : () => _run(() async {
                final res = await _bridge.rpc('nodeKey');
                return res.status;
              }),
        onPairOrConnectTrusted: _has(NodeCapability.trustedPolicy)
            ? _openTrustedPairing
            : null,
        onOpenPolicy: showPolicy ? () => setState(() => _tab = 'Policy') : null,
        onFinishTrustedLocalSetup: driver == null
            ? null
            : () => _run(driver.joinLocal),
        onOpenCenterAdmin: null,
        onLanguageChanged: (lang) =>
            unawaited(_persistMobilePrefs(language: lang)),
      ),
      'Logs' => Builder(
        builder: (context) => widget.logsBuilder!(context, nodeStatus),
      ),
      _ => MobileNodeOverview(
        status: status,
        showExitInfo: widget.showExitInfo,
        busy: _busy,
        failure: _failure,
        onConnect: widget.vpn == null ? null : () => _run(widget.vpn!.connect),
        onDisconnect: widget.vpn == null
            ? null
            : () => _run(widget.vpn!.disconnect),
        onRetryEnrollment: _has(NodeCapability.enrollment)
            ? _retryEnrollment
            : null,
        onRefresh: _refresh,
        enrollment:
            _has(NodeCapability.enrollment) &&
                status != null &&
                !running &&
                !starting
            ? _buildEnrollmentForm(context, status)
            : null,
        decentralized: _has(NodeCapability.decentralized) && status != null
            ? DecentralizedMeshCard(
                backend: MobileP2pLocalNodeBackend(_bridge),
                status: status,
                initialHostname: _hostname.text.trim(),
                busy: _busy,
                onStatusChanged: () => unawaited(_refresh()),
              )
            : null,
      ),
    };

    final connectedIpv4 = connected && config?['ipv4'] is String
        ? (config!['ipv4'] as String).split('/').first
        : null;

    final parentAppearance = widget.showAppPreferences
        ? AppAppearance.maybeOf(context)
        : null;
    final scaffold = Scaffold(
      key: ObjectKey(_bridge),
      appBar: AppBar(
        title: Row(
          mainAxisSize: MainAxisSize.min,
          spacing: 8,
          children: [
            Flexible(
              child: Text(
                tr(context, 'AckTier Node'),
                overflow: TextOverflow.ellipsis,
              ),
            ),
            if (connectedIpv4 != null)
              CockpitStatusPill(
                label: connectedIpv4,
                tone: PillTone.ok,
                dot: true,
                compact: true,
              ),
          ],
        ),
        actions: [
          if (widget.showAppPreferences)
            const CockpitThemeToggle(compact: true),
        ],
      ),
      body: IndexedStack(
        index: safeIndex,
        children: [
          for (final item in tabLabels)
            KeyedSubtree(key: ValueKey(item.label), child: pageFor(item.label)),
        ],
      ),
      bottomNavigationBar: tabLabels.length < 2
          ? null
          : DecoratedBox(
              decoration: BoxDecoration(
                border: Border(top: BorderSide(color: p.border)),
              ),
              child: NavigationBar(
                selectedIndex: safeIndex,
                labelBehavior: tabLabels.length > 5
                    ? NavigationDestinationLabelBehavior.onlyShowSelected
                    : null,
                onDestinationSelected: (idx) =>
                    setState(() => _tab = tabLabels[idx].label),
                destinations: [
                  for (final item in tabLabels)
                    NavigationDestination(
                      icon: Icon(item.icon),
                      label: tr(context, item.label),
                    ),
                ],
              ),
            ),
    );
    if (parentAppearance == null) return scaffold;
    return AppAppearance(
      setTheme: (mode) {
        parentAppearance.setTheme(mode);
        unawaited(_persistMobilePrefs(themeMode: mode.name));
      },
      setLocale: (locale) {
        parentAppearance.setLocale(locale);
        if (locale != null) {
          unawaited(_persistMobilePrefs(language: locale.languageCode));
        }
      },
      child: scaffold,
    );
  }

  void _retryEnrollment() {
    final targetUrl = _server.text.trim().isNotEmpty
        ? _server.text.trim()
        : (_status?['serverUrl'] as String? ?? '');
    unawaited(
      _run(
        () => _call('join', {
          'serverUrl': targetUrl,
          'authKey': '',
          'hostname': _hostname.text.trim(),
        }),
      ),
    );
  }

  Widget _buildEnrollmentForm(BuildContext context, Json status) {
    final embeddedTrust = hasEmbeddedTrustSuffix(_code.text);
    final ready = status['ready'] == true;
    final imported = status['trustImported'] == true;
    final trustKeyFp = shortKeyFingerprint(status['trustPublicKey'] as String?);

    return Card(
      child: ExpansionTile(
        initiallyExpanded: !ready,
        title: Text(tr(context, 'Join or update node')),
        trailing: TextButton.icon(
          onPressed: _busy
              ? null
              : () async {
                  final clip = await Clipboard.getData(Clipboard.kTextPlain);
                  final text = clip?.text?.trim() ?? '';
                  if (text.isEmpty || !mounted) return;
                  await _handleSmartPaste(text);
                },
          icon: const Icon(Icons.content_paste_go_rounded, size: 16),
          label: Text(tr(context, 'Paste invite')),
        ),
        childrenPadding: const EdgeInsets.fromLTRB(16, 0, 16, 16),
        children: [
          Form(
            key: _form,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 12,
              children: [
                CockpitField(
                  controller: _server,
                  keyboardType: TextInputType.url,
                  label: tr(context, 'Node control URL'),
                  hint: 'https://mesh.example.com:8443',
                  validator: (value) => requiredText(context, value),
                ),
                LocalNodeEnrollmentCodeField(
                  controller: _code,
                  onSmartPaste: _handleSmartPaste,
                ),
                CockpitField(
                  controller: _hostname,
                  label: tr(context, 'Hostname (optional)'),
                ),
                if (_has(NodeCapability.trustImport) && !embeddedTrust) ...[
                  Wrap(
                    alignment: WrapAlignment.spaceBetween,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    spacing: 8,
                    children: [
                      Text(
                        tr(
                          context,
                          imported
                              ? 'Trust file saved.'
                              : 'Trust file for requests without bundled trust',
                        ),
                      ),
                      if (imported && trustKeyFp != '—')
                        CockpitStatusPill(
                          label: trustKeyFp,
                          tone: PillTone.ok,
                          dot: true,
                          compact: true,
                        ),
                    ],
                  ),
                  ButtonRow(
                    children: [
                      OutlinedButton.icon(
                        onPressed: _busy ? null : () => _run(_chooseTrust),
                        icon: const Icon(Icons.file_open_outlined, size: 16),
                        label: Text(tr(context, 'Choose trust.json')),
                      ),
                      OutlinedButton.icon(
                        onPressed: _busy ? null : _pasteTrustFromClipboard,
                        icon: const Icon(Icons.content_paste_rounded, size: 16),
                        label: Text(tr(context, 'Paste trust.json')),
                      ),
                      if (imported)
                        TextButton(
                          onPressed: _busy
                              ? null
                              : () => _run(() => _call('forgetTrust')),
                          child: Text(tr(context, 'Remove saved file')),
                        ),
                    ],
                  ),
                ],
                FilledButton(
                  onPressed: _busy ? null : _join,
                  child: Text(
                    tr(
                      context,
                      !ready && _code.text.trim().isEmpty
                          ? 'Submit join request'
                          : 'Join network',
                    ),
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
