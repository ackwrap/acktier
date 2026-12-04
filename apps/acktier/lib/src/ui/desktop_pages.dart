import 'dart:io';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import '../services/desktop.dart';
import '../services/local_node.dart';
import '../services/node_backend.dart';
import '../services/trusted_backend.dart';
import 'cockpit_controls.dart';
import 'cockpit_widgets.dart';
import 'shared.dart';
import 'theme.dart';

class DesktopConnection extends StatefulWidget {
  const DesktopConnection({
    super.key,
    required this.trusted,
    this.nodeControlUrl,
    this.daemonExecutable,
    this.signingDirectory,
    this.pairingCode,
    this.recoverTrustedConnection = false,
    this.mobileBridge,
  });

  final bool trusted;
  final String? nodeControlUrl;
  final String? daemonExecutable;
  final String? signingDirectory;
  final String? pairingCode;
  final bool recoverTrustedConnection;
  final MobileNodeBackend? mobileBridge;

  @override
  State<DesktopConnection> createState() => _DesktopConnectionState();
}

class _DesktopConnectionState extends State<DesktopConnection> {
  final _form = GlobalKey<FormState>();
  late final bool _isMobile = widget.mobileBridge != null;
  late final _defaultExecutable = _isMobile
      ? ''
      : (widget.daemonExecutable ?? defaultDaemonExecutable());
  late final _defaultDirectory = _isMobile
      ? 'mobile-trusted-node'
      : Directory(widget.signingDirectory ?? desktopTrustedSigningDirectory())
            .absolute
            .path;
  late final _executable = TextEditingController(text: _defaultExecutable);
  late final _center = TextEditingController(text: widget.nodeControlUrl ?? '');
  late final _directory = TextEditingController(text: _defaultDirectory);
  late final _code = TextEditingController(text: widget.pairingCode ?? '');
  Json? _status;
  Object? _error;
  bool _busy = false;
  bool _obscureCode = true;
  late bool _showPairingCode = !widget.recoverTrustedConnection;

  @override
  void initState() {
    super.initState();
    _code.addListener(_onCodeChanged);
  }

  void _onCodeChanged() {
    if (mounted) setState(() {});
  }

  @override
  void dispose() {
    _code.removeListener(_onCodeChanged);
    _executable.dispose();
    _center.dispose();
    _directory.dispose();
    _code.dispose();
    super.dispose();
  }

  String get _executablePath {
    final path = _executable.text.trim();
    return path.isEmpty ? _defaultExecutable : path;
  }

  TrustedNodeDriver _driver() {
    final origin = centerOrigin(_center.text);
    if (widget.mobileBridge case final bridge?) {
      return MobileTrustedNode(bridge: bridge, center: origin);
    }
    final override = _directory.text.trim();
    final directory = override.isEmpty ? _defaultDirectory : override;
    if (!Directory(directory).isAbsolute) {
      throw const AppFailure('trusted_signing_directory_absolute');
    }
    return TrustedNode(DesktopDaemon(_executablePath), origin, directory);
  }

  Future<void> _pasteCode() async {
    final data = await Clipboard.getData(Clipboard.kTextPlain);
    final raw = data?.text?.trim() ?? '';
    if (raw.isEmpty || !mounted) return;
    final tokenMatch = RegExp(r'[A-Za-z0-9_-]{32}').firstMatch(raw);
    _code.text = tokenMatch?.group(0) ?? raw;
  }

  Future<void> _run(Future<void> Function() task) async {
    if (_busy || !_form.currentState!.validate()) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await task();
    } catch (error) {
      if (mounted) setState(() => _error = error);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _pair() => _run(() async {
    final code = _code.text.trim();
    if (!RegExp(r'^[A-Za-z0-9_-]{32}$').hasMatch(code)) {
      throw const AppFailure('invalid_pairing_code');
    }
    final driver = _driver();
    await driver.pair(code);
    if (!mounted) return;
    _code.clear();
    await _finish(driver);
  });

  Future<void> _openPaired() => _run(() async {
    final driver = _driver();
    if (driver is MobileTrustedNode) {
      await driver.connectPaired();
    } else if (driver is TrustedNode &&
        inspectTrustedNodeDir(driver.directory) == null) {
      await driver.command('connect');
    } else {
      await driver.list('nodes');
    }
    if (mounted) await _finish(driver);
  });

  Future<void> _finish(TrustedNodeDriver driver) async {
    if (driver is MobileTrustedNode) {
      final status = await driver.bridge.invokeStatus('status');
      final trusted = status?['trusted'];
      if (trusted is! Json || trusted['paired'] != true) {
        throw const AppFailure('trusted_identity_unavailable');
      }
      final identity = trustedIdentityFromMobileJson(
        trusted,
        fallbackCenter: driver.center,
      );
      Json snapshot = trusted;
      Object? localEnrollmentFailure;
      if (status?['ready'] != true ||
          !identity.usesCenter(status?['serverUrl'] as String?)) {
        try {
          final updated = await driver.joinLocal();
          if (updated?['trusted'] case final Json signer) snapshot = signer;
          if (updated?['ready'] != true) {
            localEnrollmentFailure = const AppFailure(
              'daemon_enrollment_unverified',
            );
          }
        } catch (error) {
          localEnrollmentFailure = error;
        }
      }
      if (!mounted) return;
      Navigator.of(context).pop(
        trustedIdentityFromMobileJson(
          snapshot,
          fallbackCenter: driver.center,
          localEnrollmentFailure: localEnrollmentFailure,
        ),
      );
      return;
    }
    final desktopNode = driver as TrustedNode;
    final identity = inspectTrustedNodeDir(desktopNode.directory);
    if (identity == null) {
      throw const AppFailure('trusted_identity_unavailable');
    }
    Navigator.of(context).pop(
      identity.withConnection(
        desktopNode.center,
        executable: desktopNode.daemon.executable == defaultDaemonExecutable()
            ? null
            : desktopNode.daemon.executable,
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final codeLen = _code.text.trim().length;
    return Scaffold(
      appBar: AppBar(
        title: Text(
          tr(context, widget.trusted ? 'Trusted node' : 'Local daemon'),
        ),
        actions: const [CockpitThemeToggle(compact: true), SizedBox(width: 12)],
      ),
      body: AppPage(
        children: [
          if (_busy) const LinearProgressIndicator(),
          if (_error case final error?) FailureText(error),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(20),
              child: Form(
                key: _form,
                canPop: !_busy,
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  spacing: 14,
                  children: [
                    CockpitPanelHeader(
                      icon: widget.trusted
                          ? Icons.verified_user_outlined
                          : Icons.terminal_rounded,
                      title: widget.trusted ? 'Trusted node' : 'Local daemon',
                      subtitle: widget.recoverTrustedConnection
                          ? 'Reconnect using the existing signing key.'
                          : widget.trusted
                          ? 'Pair this device to manage device access and network policy.'
                          : 'Use a full acktierd executable path if it is not on PATH.',
                    ),
                    if (widget.trusted) ...[
                      TextFormField(
                        controller: _center,
                        readOnly: _busy,
                        keyboardType: TextInputType.url,
                        decoration: InputDecoration(
                          labelText: tr(context, 'Node control URL'),
                          hintText: 'https://mesh.example.com:8443',
                          prefixIcon: const Icon(Icons.dns_outlined, size: 18),
                        ),
                        validator: (value) {
                          final missing = requiredText(context, value);
                          if (missing != null) return missing;
                          try {
                            centerOrigin(value!);
                            return null;
                          } catch (error) {
                            return describeFailure(context, error);
                          }
                        },
                      ),
                      if (_showPairingCode)
                        TextFormField(
                          controller: _code,
                          readOnly: _busy,
                          obscureText: _obscureCode,
                          autocorrect: false,
                          enableSuggestions: false,
                          onFieldSubmitted: (_) => _pair(),
                          decoration: InputDecoration(
                            labelText: tr(context, 'Pairing code'),
                            helperText:
                                '${tr(context, 'Use the pairing code from the center. The signing key is saved on this device.')} ($codeLen/32)',
                            helperMaxLines: 2,
                            prefixIcon: const Icon(
                              Icons.key_outlined,
                              size: 18,
                            ),
                            suffixIcon: Row(
                              mainAxisSize: MainAxisSize.min,
                              children: [
                                IconButton(
                                  tooltip: tr(context, 'Paste'),
                                  onPressed: _busy ? null : _pasteCode,
                                  icon: const Icon(
                                    Icons.content_paste_rounded,
                                    size: 18,
                                  ),
                                ),
                                IconButton(
                                  tooltip: tr(
                                    context,
                                    _obscureCode
                                        ? 'Show password'
                                        : 'Hide password',
                                  ),
                                  onPressed: () => setState(
                                    () => _obscureCode = !_obscureCode,
                                  ),
                                  icon: Icon(
                                    _obscureCode
                                        ? Icons.visibility_outlined
                                        : Icons.visibility_off_outlined,
                                    size: 18,
                                  ),
                                ),
                              ],
                            ),
                          ),
                        ),
                      ButtonRow(
                        children: [
                          if (!_showPairingCode) ...[
                            CockpitActionButton(
                              label: tr(context, 'Connect signing center'),
                              icon: Icons.link_rounded,
                              onPressed: _busy ? null : _openPaired,
                            ),
                            TextButton(
                              onPressed: _busy
                                  ? null
                                  : () =>
                                        setState(() => _showPairingCode = true),
                              child: Text(tr(context, 'Use a pairing code')),
                            ),
                          ] else ...[
                            CockpitActionButton(
                              label: tr(context, 'Pair this node'),
                              icon: Icons.link_rounded,
                              onPressed: _busy ? null : _pair,
                            ),
                            OutlinedButton.icon(
                              onPressed: _busy ? null : _openPaired,
                              icon: const Icon(Icons.login_rounded, size: 16),
                              label: Text(
                                tr(context, 'Open an already paired node'),
                              ),
                            ),
                          ],
                        ],
                      ),
                      if (!_isMobile)
                        ExpansionTile(
                          title: Text(tr(context, 'Advanced options')),
                          tilePadding: EdgeInsets.zero,
                          children: [
                            TextField(
                              controller: _directory,
                              readOnly: _busy,
                              decoration: InputDecoration(
                                labelText: tr(
                                  context,
                                  'Trusted signing directory (absolute path)',
                                ),
                                hintText: _defaultDirectory,
                                prefixIcon: const Icon(
                                  Icons.folder_outlined,
                                  size: 18,
                                ),
                              ),
                            ),
                            const SizedBox(height: 12),
                            TextField(
                              controller: _executable,
                              readOnly: _busy,
                              decoration: InputDecoration(
                                labelText: tr(context, 'acktierd executable'),
                                hintText: _defaultExecutable,
                                prefixIcon: const Icon(
                                  Icons.terminal_rounded,
                                  size: 18,
                                ),
                              ),
                            ),
                          ],
                        ),
                    ] else ...[
                      TextFormField(
                        controller: _executable,
                        readOnly: _busy,
                        decoration: InputDecoration(
                          labelText: tr(context, 'acktierd executable'),
                          prefixIcon: const Icon(
                            Icons.terminal_rounded,
                            size: 18,
                          ),
                        ),
                        validator: (value) => requiredText(context, value),
                      ),
                      ButtonRow(
                        children: [
                          CockpitActionButton(
                            label: tr(context, 'Load daemon status'),
                            icon: Icons.play_arrow_rounded,
                            onPressed: _busy
                                ? null
                                : () => _run(() async {
                                    final status = await DesktopDaemon(
                                      _executablePath,
                                    ).status();
                                    if (mounted) {
                                      setState(() => _status = status);
                                    }
                                  }),
                          ),
                        ],
                      ),
                    ],
                  ],
                ),
              ),
            ),
          ),
          if (_status case final status?)
            Card(
              child: Padding(
                padding: const EdgeInsets.all(18),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  spacing: 12,
                  children: [
                    const CockpitPanelHeader(
                      icon: Icons.monitor_heart_outlined,
                      title: 'Daemon status',
                    ),
                    JsonView(status),
                  ],
                ),
              ),
            ),
        ],
      ),
    );
  }
}
