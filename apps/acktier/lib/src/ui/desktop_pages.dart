import 'dart:io';

import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import '../services/desktop.dart';
import '../services/local_node.dart';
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
  });

  final bool trusted;
  final String? nodeControlUrl;
  final String? daemonExecutable;
  final String? signingDirectory;
  final String? pairingCode;
  final bool recoverTrustedConnection;

  @override
  State<DesktopConnection> createState() => _DesktopConnectionState();
}

class _DesktopConnectionState extends State<DesktopConnection> {
  final _form = GlobalKey<FormState>();
  late final _defaultExecutable =
      widget.daemonExecutable ?? defaultDaemonExecutable();
  late final _defaultDirectory = Directory(
    widget.signingDirectory ?? desktopTrustedSigningDirectory(),
  ).absolute.path;
  late final _executable = TextEditingController(text: _defaultExecutable);
  late final _center = TextEditingController(text: widget.nodeControlUrl ?? '');
  late final _directory = TextEditingController(text: _defaultDirectory);
  late final _code = TextEditingController(text: widget.pairingCode ?? '');
  Json? _status;
  Object? _error;
  bool _busy = false;

  @override
  void dispose() {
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

  TrustedNode _node() {
    final override = _directory.text.trim();
    final directory = override.isEmpty ? _defaultDirectory : override;
    if (!Directory(directory).isAbsolute) {
      throw const AppFailure('trusted_signing_directory_absolute');
    }
    return TrustedNode(
      DesktopDaemon(_executablePath),
      centerOrigin(_center.text),
      directory,
    );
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
    final node = _node();
    await node.pair(code);
    if (!mounted) return;
    _code.clear();
    _finish(node);
  });

  Future<void> _openPaired() => _run(() async {
    final node = _node();
    await node.list('nodes');
    if (mounted) _finish(node);
  });

  void _finish(TrustedNode node) {
    final identity = inspectTrustedNodeDir(node.directory);
    if (identity == null) {
      throw const AppFailure('trusted_identity_unavailable');
    }
    Navigator.of(context).pop(
      identity.withConnection(
        node.center,
        executable: node.daemon.executable == defaultDaemonExecutable()
            ? null
            : node.daemon.executable,
      ),
    );
  }

  @override
  Widget build(BuildContext context) => Scaffold(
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
                    if (!widget.recoverTrustedConnection)
                      TextFormField(
                        controller: _code,
                        readOnly: _busy,
                        obscureText: true,
                        autocorrect: false,
                        enableSuggestions: false,
                        onFieldSubmitted: (_) => _pair(),
                        decoration: InputDecoration(
                          labelText: tr(context, 'Pairing code'),
                          prefixIcon: const Icon(Icons.key_outlined, size: 18),
                        ),
                      ),
                    ButtonRow(
                      children: [
                        if (widget.recoverTrustedConnection)
                          CockpitActionButton(
                            label: tr(context, 'Connect signing center'),
                            icon: Icons.link_rounded,
                            onPressed: _busy ? null : _openPaired,
                          )
                        else ...[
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
