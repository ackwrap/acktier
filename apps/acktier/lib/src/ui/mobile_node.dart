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
import '../services/trusted_backend.dart';
import 'cockpit_controls.dart';
import 'cockpit_widgets.dart';
import 'connection.dart';
import 'desktop_pages.dart';
import 'local_node_enrollment.dart';
import 'mobile_node_tabs.dart';
import 'local_node_overview.dart';
import 'nat_labels.dart';
import 'shared.dart';
import 'theme.dart';
import 'trusted_acl_studio.dart';

class MobileNodePage extends StatefulWidget {
  const MobileNodePage({super.key});

  @override
  State<MobileNodePage> createState() => _MobileNodePageState();
}

class _MobileNodePageState extends State<MobileNodePage>
    with WidgetsBindingObserver {
  static const _bridge = MobileVpnBridge();

  final _form = GlobalKey<FormState>();
  final _server = TextEditingController();
  final _code = TextEditingController();
  final _hostname = TextEditingController();
  Json? _status;
  Json? _trustedSnapshot;
  TrustedNodeIdentity? _trustedOverride;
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

  void _onCodeChanged() {
    if (mounted) setState(() {});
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
      if (_pollTicks % 3 == 0 &&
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
      _refreshing = false;
    }
  }

  void _accept(Json status) {
    if (!mounted) return;
    final server = status['serverUrl'] as String?;
    if (server != null && _status == null && _server.text.isEmpty) {
      _server.text = server;
    }
    if (!_preferencesApplied && status['preferences'] is Json) {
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
      _refreshing = false;
    }
  }

  Future<void> _run(Future<Json?> Function() action) async {
    if (_busy) return;
    _statusRequest++;
    setState(() {
      _busy = true;
      _failure = null;
    });
    try {
      final status = await action() ?? await _call('status');
      if (status != null) _accept(status);
    } on Object catch (error) {
      if (mounted) setState(() => _failure = error);
    } finally {
      if (mounted) setState(() => _busy = false);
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
      final trust = parsed.trustJson;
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

  Future<void> _openCenterAdmin() async {
    final identity = await Navigator.of(context).push<TrustedNodeIdentity>(
      MaterialPageRoute(
        builder: (ctx) => CenterConnection(
          mobileBridge: _bridge,
          onTrustedNodeReady: (id) => Navigator.of(ctx).pop(id),
        ),
      ),
    );
    if (mounted && identity != null) {
      await _useTrustedIdentity(identity, 'Overview');
    }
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
    final pending = status?['pending'] == true;
    final imported = status?['trustImported'] == true;
    final trustKeyFp = shortKeyFingerprint(
      status?['trustPublicKey'] as String?,
    );
    final config = status?['interface'] as Json?;
    final nodeStatus = connected ? (status?['nodeStatus'] as Json?) : null;
    final trustedJson = _trustedSnapshot;
    final trusted = _trustedIdentity;
    final nodeKey = status?['nodeKey'] as String?;
    final server = status?['serverUrl'] as String? ?? '—';
    final errorCode = status?['errorCode'];
    final localizedFailure =
        _failure ??
        (errorCode is String
            ? AppFailure(errorCode, status?['errorDetail'] as String?)
            : null);

    final vpnState = switch ((connected, starting, running)) {
      (true, _, _) => 'VPN connected',
      (_, true, _) => 'Starting VPN',
      (_, _, true) => 'Waiting for control',
      _ => 'VPN disconnected',
    };
    final vpnTone = switch ((connected, starting, running)) {
      (true, _, _) => PillTone.ok,
      (_, true, _) || (_, _, true) => PillTone.info,
      _ => PillTone.neutral,
    };
    final enrollmentState = pending
        ? 'Waiting for approval'
        : ready
        ? 'Enrollment saved'
        : 'Not joined to a center';

    final driver = trusted?.centerUrl != null
        ? MobileTrustedNode(
            bridge: _bridge,
            center: centerOrigin(trusted!.centerUrl!),
            directory: trusted.directory,
          )
        : null;

    final tabLabels = <({String label, IconData icon})>[
      (label: 'Overview', icon: Icons.dashboard_outlined),
      (label: 'Nodes', icon: Icons.devices_outlined),
      if (trusted != null) (label: 'Policy', icon: Icons.policy_outlined),
      (label: 'Diagnostics', icon: Icons.radar_rounded),
      (label: 'Config', icon: Icons.tune_rounded),
    ];
    final safeIndex = tabLabels
        .indexWhere((item) => item.label == _tab)
        .clamp(0, tabLabels.length - 1);

    Widget pageFor(String name) => switch (name) {
      'Nodes' => MobilePeersTab(
        authorized: connected,
        nodeStatus: nodeStatus,
        bridge: _bridge,
        onRefresh: _refresh,
        onOpenPolicy: trusted != null
            ? () => setState(() => _tab = 'Policy')
            : null,
      ),
      'Policy' => TrustedAclStudio(
        identity: trusted!,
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
        onRefresh: _refresh,
      ),
      'Config' => MobileConfigTab(
        busy: _busy,
        ready:
            ready &&
            trusted?.usesCenter(status?['serverUrl'] as String?) == true,
        running: running || starting,
        nodeKey: nodeKey,
        trusted: trusted,
        trustJson: trustedJson?['trustJson'] as String?,
        failure: _failure,
        onShowNodeKey: () => _run(() async {
          final res = await _bridge.rpc('nodeKey');
          return res.status;
        }),
        onPairOrConnectTrusted: _openTrustedPairing,
        onOpenPolicy: () => setState(() => _tab = 'Policy'),
        onFinishTrustedLocalSetup: driver == null
            ? null
            : () => _run(driver.joinLocal),
        onOpenCenterAdmin: _openCenterAdmin,
        onLanguageChanged: (lang) =>
            unawaited(_persistMobilePrefs(language: lang)),
      ),
      _ => _buildOverviewTab(
        context,
        status: status,
        connected: connected,
        running: running,
        starting: starting,
        ready: ready,
        pending: pending,
        imported: imported,
        trustKeyFp: trustKeyFp,
        config: config,
        nodeStatus: nodeStatus,
        nodeKey: nodeKey,
        server: server,
        vpnState: vpnState,
        vpnTone: vpnTone,
        enrollmentState: enrollmentState,
        localizedFailure: localizedFailure,
      ),
    };

    final connectedIpv4 = connected && config?['ipv4'] is String
        ? (config!['ipv4'] as String).split('/').first
        : null;

    final parentAppearance = AppAppearance.maybeOf(context);
    final scaffold = Scaffold(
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
          const CockpitThemeToggle(compact: true),
          IconButton(
            tooltip: tr(context, 'Center administration'),
            icon: const Icon(Icons.admin_panel_settings_outlined),
            onPressed: _openCenterAdmin,
          ),
        ],
      ),
      body: IndexedStack(
        index: safeIndex,
        children: [
          for (final item in tabLabels)
            KeyedSubtree(key: ValueKey(item.label), child: pageFor(item.label)),
        ],
      ),
      bottomNavigationBar: DecoratedBox(
        decoration: BoxDecoration(
          border: Border(top: BorderSide(color: p.border)),
        ),
        child: NavigationBar(
          selectedIndex: safeIndex,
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

  Widget _buildOverviewTab(
    BuildContext context, {
    required Json? status,
    required bool connected,
    required bool running,
    required bool starting,
    required bool ready,
    required bool pending,
    required bool imported,
    required String trustKeyFp,
    required Json? config,
    required Json? nodeStatus,
    required String? nodeKey,
    required String server,
    required String vpnState,
    required PillTone vpnTone,
    required String enrollmentState,
    required Object? localizedFailure,
  }) {
    final step = connected ? 3 : (ready ? 2 : (pending ? 1 : 0));
    final embeddedTrust = hasEmbeddedTrustSuffix(_code.text);
    final peers = (nodeStatus?['peers'] as List? ?? const [])
        .whereType<Json>()
        .toList(growable: false);
    final onlinePeers = peers.where((x) => x['online'] == true).length;
    final relayRtt = (nodeStatus?['centerRelayRttMs'] as num?)?.toDouble() ?? 0;
    final relayConnected = nodeStatus?['relayConnected'] == true;
    final nat = nodeStatus?['nat'] as Map?;
    final routes = (config?['routes'] as List? ?? const [])
        .map((e) => '$e')
        .toList(growable: false);
    var totalBytes = nodeStatus?['peerRelayedBytes'] as int?;
    for (final peer in peers) {
      final rx = (peer['rxBytes'] as num?)?.toInt();
      final tx = (peer['txBytes'] as num?)?.toInt();
      if (totalBytes == null || rx == null || tx == null) {
        totalBytes = null;
        break;
      }
      totalBytes += rx + tx;
    }

    return AppPage(
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 8,
              children: [
                CockpitPanelHeader(
                  icon: Icons.shield_outlined,
                  title: 'Mobile node',
                  subtitle:
                      'Only AckTier peers and approved subnets use the VPN.',
                  trailing: status == null
                      ? null
                      : CockpitStatusPill(
                          label: tr(context, vpnState),
                          tone: vpnTone,
                          dot: connected || starting,
                          compact: true,
                        ),
                ),
                if (!connected && (pending || ready))
                  NodeOnboardingStepper(
                    activeStep: step,
                    step3Label: 'Connect VPN',
                  ),
                Wrap(
                  spacing: 12,
                  runSpacing: 4,
                  children: [
                    Text(
                      status == null
                          ? 'VPN: ${tr(context, 'Unknown')}'
                          : tr(context, vpnState),
                    ),
                    Text(
                      '${tr(context, 'Enrollment')}: ${tr(context, status == null ? 'Unknown' : enrollmentState)}',
                    ),
                  ],
                ),
                Text('${tr(context, 'Saved center URL')}: $server'),
                if (nodeKey != null && nodeKey.isNotEmpty && !connected)
                  DevicePublicKeyBanner(nodeKey: nodeKey, highlight: pending),
                if (connected && config != null)
                  Wrap(
                    spacing: 10,
                    runSpacing: 8,
                    children: [
                      for (final family in ['IPv4', 'IPv6'])
                        if (config[family.toLowerCase()]
                            case final String address when address.isNotEmpty)
                          InkWell(
                            borderRadius: BorderRadius.circular(8),
                            onTap: () async {
                              final host = address.split('/').first;
                              await Clipboard.setData(
                                ClipboardData(text: host),
                              );
                              if (context.mounted) {
                                showNotice(context, 'Copied');
                              }
                            },
                            child: Text('$family: ${address.split('/').first}'),
                          ),
                      if (routes.isNotEmpty)
                        CockpitStatusPill(
                          label: '${routes.length} ${tr(context, 'subnets')}',
                          tone: PillTone.info,
                          compact: true,
                        ),
                    ],
                  ),
                if (_busy || starting) const LinearProgressIndicator(),
                if (localizedFailure != null) FailureText(localizedFailure),
                ButtonRow(
                  children: [
                    if (ready && !pending && !running && !starting)
                      FilledButton.icon(
                        onPressed: _busy
                            ? null
                            : () => _run(() => _call('connect')),
                        icon: const Icon(Icons.lock_outline_rounded),
                        label: Text(tr(context, 'Connect VPN')),
                      ),
                    if (pending && !running && !starting)
                      FilledButton.icon(
                        onPressed: _busy
                            ? null
                            : () {
                                final targetUrl = _server.text.trim().isNotEmpty
                                    ? _server.text.trim()
                                    : (status?['serverUrl'] as String? ?? '');
                                unawaited(
                                  _run(
                                    () => _call('join', {
                                      'serverUrl': targetUrl,
                                      'authKey': '',
                                      'hostname': _hostname.text.trim(),
                                    }),
                                  ),
                                );
                              },
                        icon: const Icon(Icons.verified_outlined),
                        label: Text(tr(context, 'Retry enrollment')),
                      ),
                    if (running || starting)
                      OutlinedButton(
                        onPressed: _busy
                            ? null
                            : () => _run(() => _call('disconnect')),
                        child: Text(tr(context, 'Disconnect')),
                      ),
                    TextButton(
                      onPressed: _busy ? null : _refresh,
                      child: Text(tr(context, 'Refresh')),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
        if (connected && nodeStatus != null)
          CockpitResponsiveGrid(
            minItemWidth: 150,
            maxColumns: 3,
            children: [
              CockpitKpiCard(
                icon: Icons.layers_outlined,
                label: tr(context, 'Online mesh nodes'),
                value: '${onlinePeers + 1} / ${peers.length + 1}',
                tone: PillTone.ok,
              ),
              CockpitKpiCard(
                icon: Icons.bolt_rounded,
                label: tr(context, 'Center relay RTT'),
                value: relayConnected && relayRtt > 0
                    ? '${relayRtt.toStringAsFixed(1)} ms'
                    : '—',
                subtitle: nat != null
                    ? '${tr(context, 'Local IPv4 NAT')}: ${natTypeLabel(context, nat)}'
                    : null,
                subtitleMaxLines: 3,
                tone: relayConnected ? PillTone.info : PillTone.neutral,
              ),
              CockpitKpiCard(
                icon: Icons.swap_vert_rounded,
                label: tr(context, 'Total traffic'),
                value: totalBytes == null
                    ? '—'
                    : formatBytesCompact(totalBytes),
                tone: PillTone.ok,
              ),
            ],
          ),
        if (status != null && !running && !starting)
          Card(
            child: ExpansionTile(
              initiallyExpanded: !ready,
              title: Text(tr(context, 'Join or update node')),
              trailing: TextButton.icon(
                onPressed: _busy
                    ? null
                    : () async {
                        final clip = await Clipboard.getData(
                          Clipboard.kTextPlain,
                        );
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
                      TextFormField(
                        controller: _server,
                        keyboardType: TextInputType.url,
                        decoration: InputDecoration(
                          labelText: tr(context, 'Node control URL'),
                          hintText: 'https://mesh.example.com:8443',
                        ),
                        validator: (value) => requiredText(context, value),
                      ),
                      LocalNodeEnrollmentCodeField(
                        controller: _code,
                        onSmartPaste: _handleSmartPaste,
                      ),
                      TextField(
                        controller: _hostname,
                        decoration: InputDecoration(
                          labelText: tr(context, 'Hostname (optional)'),
                        ),
                      ),
                      if (!embeddedTrust) ...[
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
                                    : 'Trust file (trusted node or older code)',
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
                              onPressed: _busy
                                  ? null
                                  : () => _run(_chooseTrust),
                              icon: const Icon(
                                Icons.file_open_outlined,
                                size: 16,
                              ),
                              label: Text(tr(context, 'Choose trust.json')),
                            ),
                            OutlinedButton.icon(
                              onPressed: _busy
                                  ? null
                                  : _pasteTrustFromClipboard,
                              icon: const Icon(
                                Icons.content_paste_rounded,
                                size: 16,
                              ),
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
                        child: Text(tr(context, 'Join network')),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
      ],
    );
  }
}
