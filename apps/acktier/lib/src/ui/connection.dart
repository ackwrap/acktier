import 'dart:async';

import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import '../services/desktop.dart';
import '../services/local_node.dart';
import '../services/node_backend.dart';
import 'brand.dart';
import 'center_pages.dart';
import 'cockpit_controls.dart';
import 'cockpit_widgets.dart';
import 'desktop_pages.dart';
import 'shared.dart';
import 'sign_in_frame.dart';
import 'theme.dart';

class CenterConnection extends StatefulWidget {
  const CenterConnection({
    super.key,
    this.initialClient,
    this.initialSession,
    this.daemonExecutable,
    this.mobileBridge,
    this.onTrustedNodeReady,
  });

  final CenterClient? initialClient;
  final CenterSession? initialSession;
  final String? daemonExecutable;
  final MobileNodeBackend? mobileBridge;
  final ValueChanged<TrustedNodeIdentity>? onTrustedNodeReady;

  @override
  State<CenterConnection> createState() => _CenterConnectionState();
}

class _CenterConnectionState extends State<CenterConnection> {
  final _address = TextEditingController(text: 'http://127.0.0.1:8444');
  final _password = TextEditingController();
  CenterClient? _client;
  CenterSession? _session;
  Object? _notice;

  @override
  void initState() {
    super.initState();
    _client = widget.initialClient;
    _session = widget.initialSession;
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _client?.language = Localizations.localeOf(context).languageCode;
  }

  @override
  void dispose() {
    _address.dispose();
    _password.dispose();
    _client?.close();
    super.dispose();
  }

  void _signOut({Object? notice}) {
    final client = _client;
    _client = null;
    _session = null;
    if (client != null) {
      unawaited(client.logout().catchError((_) {}).whenComplete(client.close));
    }
    setState(() => _notice = notice);
  }

  @override
  Widget build(BuildContext context) {
    final client = _client;
    final session = _session;
    if (client == null || session == null) {
      return _SignInPage(
        address: _address,
        password: _password,
        notice: _notice,
        daemonExecutable: widget.daemonExecutable,
        mobileBridge: widget.mobileBridge,
        onTrustedNodeReady: widget.onTrustedNodeReady,
        onSignedIn: (newClient, newSession) => setState(() {
          _client?.close();
          _client = newClient;
          _session = newSession;
          _notice = null;
        }),
      );
    }
    if (session.needsSetup) {
      return _SetupPage(
        client: client,
        session: session,
        onSession: (next) => setState(() => _session = next),
        signOut: _signOut,
        daemonExecutable: widget.daemonExecutable,
        mobileBridge: widget.mobileBridge,
        onTrustedNodeReady: widget.onTrustedNodeReady,
      );
    }
    return CenterConsole(client: client, session: session, signOut: _signOut);
  }
}

class _SignInPage extends StatefulWidget {
  const _SignInPage({
    required this.address,
    required this.password,
    required this.notice,
    required this.onSignedIn,
    this.daemonExecutable,
    this.mobileBridge,
    this.onTrustedNodeReady,
  });

  final TextEditingController address;
  final TextEditingController password;
  final Object? notice;
  final void Function(CenterClient, CenterSession) onSignedIn;
  final String? daemonExecutable;
  final MobileNodeBackend? mobileBridge;
  final ValueChanged<TrustedNodeIdentity>? onTrustedNodeReady;

  @override
  State<_SignInPage> createState() => _SignInPageState();
}

class _SignInPageState extends State<_SignInPage> {
  final _form = GlobalKey<FormState>();
  Object? _error;
  bool _busy = false;
  bool _obscure = true;

  Future<void> _submit() async {
    if (_busy || !_form.currentState!.validate()) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    CenterClient? client;
    try {
      final origin = centerOrigin(widget.address.text);
      final language = Localizations.localeOf(context).languageCode;
      client = CenterClient(
        origin,
        language: language,
        onSessionExpired: () {
          if (!mounted) return;
          final host = context
              .findAncestorStateOfType<_CenterConnectionState>();
          host?._signOut(notice: const AppFailure('unauthenticated'));
        },
      );
      final session = await client.login(widget.password.text);
      if (!mounted) {
        client.close();
        return;
      }
      widget.password.clear();
      widget.onSignedIn(client, session);
    } catch (error) {
      client?.close();
      if (mounted) setState(() => _error = error);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final p = CockpitPalette.of(context);
    final error = _error ?? widget.notice;
    final canGoBack = ModalRoute.of(context)?.isFirst == false;
    return SignInFrame(
      onBack: canGoBack ? () => Navigator.of(context).maybePop() : null,
      form: Form(
        key: _form,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          spacing: 14,
          children: [
            Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              spacing: 4,
              children: [
                Text(
                  tr(context, 'Connect to center'),
                  style: theme.textTheme.headlineSmall,
                ),
                Text(
                  tr(
                    context,
                    'Sign in with your center’s administrator password.',
                  ),
                  style: theme.textTheme.bodySmall?.copyWith(color: p.muted),
                ),
              ],
            ),
            if (error != null) FailureText(error),
            TextFormField(
              controller: widget.address,
              readOnly: _busy,
              keyboardType: TextInputType.url,
              textInputAction: TextInputAction.next,
              autofillHints: const [AutofillHints.url],
              decoration: InputDecoration(
                labelText: tr(context, 'Center admin URL'),
                prefixIcon: const Icon(Icons.dns_outlined, size: 18),
              ),
              validator: (value) {
                final missing = requiredText(context, value);
                if (missing != null) return missing;
                try {
                  centerOrigin(value!);
                  return null;
                } catch (e) {
                  return describeFailure(context, e);
                }
              },
            ),
            TextFormField(
              controller: widget.password,
              readOnly: _busy,
              obscureText: _obscure,
              textInputAction: TextInputAction.done,
              autofillHints: const [AutofillHints.password],
              onFieldSubmitted: (_) => _submit(),
              decoration: InputDecoration(
                labelText: tr(context, 'Administrator password'),
                prefixIcon: const Icon(Icons.lock_outline_rounded, size: 18),
                suffixIcon: IconButton(
                  tooltip: tr(
                    context,
                    _obscure ? 'Show password' : 'Hide password',
                  ),
                  onPressed: () => setState(() => _obscure = !_obscure),
                  icon: Icon(
                    _obscure
                        ? Icons.visibility_outlined
                        : Icons.visibility_off_outlined,
                    size: 18,
                  ),
                ),
              ),
              validator: (value) => requiredText(context, value),
            ),
            const SizedBox(height: 2),
            FilledButton(
              onPressed: _busy ? null : _submit,
              style: FilledButton.styleFrom(
                minimumSize: const Size.fromHeight(44),
              ),
              child: Text(tr(context, _busy ? 'Signing in…' : 'Sign in')),
            ),
            if (supportsLocalDaemon || widget.onTrustedNodeReady != null) ...[
              const SizedBox(height: 4),
              Divider(height: 1, color: p.border),
              Text(
                tr(context, 'On this device'),
                style: theme.textTheme.labelMedium?.copyWith(color: p.muted),
              ),
              ButtonRow(
                children: [
                  if (supportsLocalDaemon)
                    OutlinedButton.icon(
                      onPressed: _busy
                          ? null
                          : () => Navigator.of(context).push<void>(
                              MaterialPageRoute(
                                builder: (_) =>
                                    const DesktopConnection(trusted: false),
                              ),
                            ),
                      icon: const Icon(Icons.terminal_rounded, size: 16),
                      label: Text(tr(context, 'Local daemon')),
                    ),
                  if (widget.onTrustedNodeReady case final onReady?)
                    OutlinedButton.icon(
                      onPressed: _busy
                          ? null
                          : () async {
                              final identity = await Navigator.of(context)
                                  .push<TrustedNodeIdentity>(
                                    MaterialPageRoute(
                                      builder: (_) => DesktopConnection(
                                        trusted: true,
                                        daemonExecutable:
                                            widget.daemonExecutable,
                                        mobileBridge: widget.mobileBridge,
                                      ),
                                    ),
                                  );
                              if (mounted && identity != null) {
                                onReady(identity);
                              }
                            },
                      icon: const Icon(Icons.verified_user_outlined, size: 16),
                      label: Text(tr(context, 'Trusted node')),
                    ),
                ],
              ),
            ],
          ],
        ),
      ),
    );
  }
}

class _SetupPage extends StatefulWidget {
  const _SetupPage({
    required this.client,
    required this.session,
    required this.onSession,
    required this.signOut,
    this.daemonExecutable,
    this.mobileBridge,
    this.onTrustedNodeReady,
  });

  final CenterClient client;
  final CenterSession session;
  final ValueChanged<CenterSession> onSession;
  final VoidCallback signOut;
  final String? daemonExecutable;
  final MobileNodeBackend? mobileBridge;
  final ValueChanged<TrustedNodeIdentity>? onTrustedNodeReady;

  @override
  State<_SetupPage> createState() => _SetupPageState();
}

class _SetupPageState extends State<_SetupPage> {
  final _pool = TextEditingController();
  final _last = TextEditingController();
  Timer? _timer;
  Json? _pairing;
  Object? _error;
  bool _busy = false;
  bool _checking = false;
  late bool _trusted = _waiting;
  bool get _waiting => widget.session.mode == SigningMode.waiting;

  @override
  void initState() {
    super.initState();
    _timer = Timer.periodic(const Duration(seconds: 4), (_) async {
      if (!_waiting || _busy || _checking) return;
      try {
        await _reload();
      } catch (_) {
        // Keep pairing code visible during transient outages.
      }
    });
  }

  @override
  void dispose() {
    _timer?.cancel();
    _pool.dispose();
    _last.dispose();
    super.dispose();
  }

  Future<void> _reload() async {
    if (_checking) return;
    _checking = true;
    try {
      final session = await widget.client.session();
      if (mounted) widget.onSession(session);
    } finally {
      _checking = false;
    }
  }

  Future<void> _run(Future<void> Function() operation) async {
    if (_busy || _checking) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await operation();
    } catch (error) {
      if (mounted) setState(() => _error = error);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _pairOnThisDevice() => _run(() async {
    final identity = await Navigator.of(context).push<TrustedNodeIdentity>(
      MaterialPageRoute(
        builder: (_) => DesktopConnection(
          trusted: true,
          nodeControlUrl: widget.session.nodeControlUrl,
          pairingCode: _pairing?['code'] as String?,
          daemonExecutable: widget.daemonExecutable,
          mobileBridge: widget.mobileBridge,
        ),
      ),
    );
    if (mounted && identity != null) {
      widget.onTrustedNodeReady?.call(identity);
    }
  });

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: Row(
          mainAxisSize: MainAxisSize.min,
          spacing: 10,
          children: [
            const BrandLockup(markSize: 24),
            CockpitStatusPill(
              label: tr(context, 'Initial setup'),
              tone: PillTone.info,
              compact: true,
            ),
          ],
        ),
        actions: [
          const CockpitThemeToggle(compact: true),
          const SizedBox(width: 6),
          const CockpitLanguageButton(),
          const SizedBox(width: 6),
          IconButton(
            onPressed: _busy ? null : widget.signOut,
            tooltip: tr(context, 'Sign out'),
            icon: const Icon(Icons.logout_rounded),
          ),
          const SizedBox(width: 8),
        ],
      ),
      body: AppPage(
        children: [
          if (_busy) const LinearProgressIndicator(),
          if (_error case final error?) FailureText(error),
          if (!_waiting)
            Card(
              child: Padding(
                padding: const EdgeInsets.all(20),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  spacing: 14,
                  children: [
                    CockpitPanelHeader(
                      icon: Icons.security_rounded,
                      title: 'Choose signing mode',
                      subtitle:
                          'Select how network policy snapshots are signed.',
                    ),
                    SegmentedButton<bool>(
                      segments: [
                        ButtonSegment(
                          value: false,
                          icon: const Icon(Icons.hub_outlined, size: 17),
                          label: Text(tr(context, 'Center-managed signing')),
                        ),
                        ButtonSegment(
                          value: true,
                          icon: const Icon(
                            Icons.verified_user_outlined,
                            size: 17,
                          ),
                          label: Text(tr(context, 'Trusted node')),
                        ),
                      ],
                      selected: {_trusted},
                      onSelectionChanged: _busy
                          ? null
                          : (values) =>
                                setState(() => _trusted = values.single),
                    ),
                  ],
                ),
              ),
            ),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(22),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                spacing: 14,
                children: [
                  if (_waiting || _trusted) ...[
                    CockpitPanelHeader(
                      icon: Icons.verified_user_outlined,
                      title: 'Trusted node',
                      subtitle: 'A single trusted node signs policy. The center becomes read-only.',
                      trailing: _waiting
                          ? CockpitStatusPill(
                              label: tr(context, 'Waiting for pairing'),
                              tone: PillTone.warn,
                              dot: true,
                            )
                          : null,
                    ),
                    if (_waiting)
                      Semantics(
                        liveRegion: true,
                        child: Container(
                          padding: const EdgeInsets.all(12),
                          decoration: BoxDecoration(
                            color: p.warnSoft,
                            borderRadius: BorderRadius.circular(10),
                            border: Border.all(
                              color: p.warn.withValues(alpha: .35),
                            ),
                          ),
                          child: Text(
                            tr(
                              context,
                              'Waiting for the trusted node. Devices cannot join yet.',
                            ),
                            style: theme.textTheme.bodyMedium?.copyWith(
                              color: p.warn,
                            ),
                          ),
                        ),
                      ),
                    if (_pairing case final pairing?)
                      Container(
                        padding: const EdgeInsets.all(14),
                        decoration: BoxDecoration(
                          color: p.cardSubtle,
                          borderRadius: BorderRadius.circular(12),
                          border: Border.all(color: p.borderStrong),
                        ),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          spacing: 6,
                          children: [
                            Text(
                              tr(context, 'Pairing code'),
                              style: theme.textTheme.labelMedium,
                            ),
                            SelectableText(
                              pairing['code'] as String,
                              style: theme.textTheme.titleMedium?.copyWith(
                                fontFamily: 'monospace',
                                fontWeight: FontWeight.w700,
                              ),
                            ),
                            Text(
                              '${tr(context, 'Expires')}: ${localTimestamp(context, pairing['expiresAt']) ?? pairing['expiresAt']}',
                              style: theme.textTheme.bodySmall,
                            ),
                          ],
                        ),
                      ),
                    ButtonRow(
                      children: [
                        FilledButton.icon(
                          onPressed: _busy
                              ? null
                              : () => _run(() async {
                                  final code = await widget.client.call(
                                    'POST',
                                    '/setup/trusted-node',
                                  ) as Json;
                                  if (!mounted) return;
                                  setState(() => _pairing = code);
                                  await _reload();
                                }),
                          icon: const Icon(Icons.key_rounded, size: 17),
                          label: Text(tr(context, 'Generate pairing code')),
                        ),
                        if (_pairing case final pairing?)
                          OutlinedButton.icon(
                            onPressed: () => showValue(
                              context,
                              'Pairing code',
                              pairing['code'] as String,
                            ),
                            icon: const Icon(Icons.copy_rounded, size: 16),
                            label: Text(tr(context, 'Copy')),
                          ),
                        if ((supportsLocalDaemon ||
                                widget.mobileBridge != null) &&
                            _waiting &&
                            widget.onTrustedNodeReady != null)
                          OutlinedButton.icon(
                            onPressed: _busy ? null : _pairOnThisDevice,
                            icon: Icon(
                              widget.mobileBridge != null
                                  ? Icons.smartphone_rounded
                                  : Icons.computer_rounded,
                              size: 16,
                            ),
                            label: Text(
                              tr(
                                context,
                                widget.mobileBridge != null
                                    ? 'Pair on this device'
                                    : 'Pair on this desktop',
                              ),
                            ),
                          ),
                        if (_waiting)
                          OutlinedButton.icon(
                            onPressed: _busy ? null : () => _run(_reload),
                            icon: const Icon(Icons.refresh_rounded, size: 16),
                            label: Text(tr(context, 'Reload session')),
                          ),
                      ],
                    ),
                  ] else ...[
                    const CockpitPanelHeader(
                      icon: Icons.hub_outlined,
                      title: 'Center-managed signing',
                      subtitle: 'The center stores the signing key and signs network policy.',
                    ),
                    TextField(
                      controller: _pool,
                      readOnly: _busy,
                      decoration: InputDecoration(
                        labelText: tr(context, 'IPv4 pool (optional)'),
                        hintText: '10.77.0.0/16',
                      ),
                    ),
                    TextField(
                      controller: _last,
                      readOnly: _busy,
                      decoration: InputDecoration(
                        labelText: tr(context, 'Last IPv4 subnet (optional)'),
                      ),
                    ),
                    ButtonRow(
                      children: [
                        FilledButton.icon(
                          onPressed: _busy
                              ? null
                              : () => _run(() async {
                                  if (!await confirm(
                                    context,
                                    'Initialize center',
                                    detail: 'The center stores the signing key and signs network policy.',
                                  )) {
                                    return;
                                  }
                                  await widget.client.call(
                                    'POST',
                                    '/setup/managed',
                                    body: {
                                      'confirm': true,
                                      'ipv4Pool': _pool.text.trim(),
                                      'ipv4LastSubnet': _last.text.trim(),
                                    },
                                  );
                                  await _reload();
                                }),
                          icon: const Icon(
                            Icons.rocket_launch_rounded,
                            size: 17,
                          ),
                          label: Text(tr(context, 'Initialize center')),
                        ),
                      ],
                    ),
                  ],
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }
}
