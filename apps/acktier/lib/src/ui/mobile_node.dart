import 'dart:async';
import 'dart:convert';

import 'package:file_selector/file_selector.dart';
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import '../services/enrollment_trust.dart';
import 'cockpit_widgets.dart';
import 'connection.dart';
import 'local_node_enrollment.dart';
import 'shared.dart';

class MobileNodePage extends StatefulWidget {
  const MobileNodePage({super.key});

  @override
  State<MobileNodePage> createState() => _MobileNodePageState();
}

class _MobileNodePageState extends State<MobileNodePage>
    with WidgetsBindingObserver {
  static const _vpn = MethodChannel('com.ackwrap.acktier/vpn');

  final _form = GlobalKey<FormState>();
  final _server = TextEditingController();
  final _code = TextEditingController();
  final _hostname = TextEditingController();
  Json? _status;
  Object? _failure;
  Timer? _poll;
  bool _busy = false;
  bool _refreshing = false;
  int _statusRequest = 0;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _resumePolling();
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _poll?.cancel();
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
      if (ModalRoute.of(context)?.isCurrent ?? true) unawaited(_refresh());
    });
  }

  Future<Json?> _call(String command, [Object? arguments]) async {
    try {
      final result = await _vpn.invokeMethod<String>(command, arguments);
      return result == null ? null : jsonDecode(result) as Json;
    } on PlatformException catch (error) {
      throw AppFailure(error.code, error.message);
    }
  }

  void _accept(Json status) {
    if (!mounted) return;
    final server = status['serverUrl'] as String?;
    if (server != null && _status == null && _server.text.isEmpty) {
      _server.text = server;
    }
    setState(() => _status = status);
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
    final file = await openFile();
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

  @override
  Widget build(BuildContext context) {
    final status = _status;
    final connected =
        status?['connected'] == true && status?['authorized'] == true;
    final running = status?['running'] == true;
    final starting = status?['starting'] == true;
    final ready = status?['ready'] == true;
    final pending = status?['pending'] == true;
    final imported = status?['trustImported'] == true;
    final config = status?['interface'] as Json?;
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
    final enrollmentState = pending
        ? 'Waiting for approval'
        : ready
        ? 'Enrollment saved'
        : 'Not joined to a center';
    return Scaffold(
      appBar: AppBar(
        title: Text(tr(context, 'AckTier Node')),
        actions: [
          IconButton(
            tooltip: tr(context, 'Center administration'),
            icon: const Icon(Icons.admin_panel_settings_outlined),
            onPressed: () => Navigator.of(context).push<void>(
              MaterialPageRoute(builder: (_) => const CenterConnection()),
            ),
          ),
        ],
      ),
      body: AppPage(
        children: [
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                spacing: 12,
                children: [
                  CockpitPanelHeader(
                    icon: Icons.shield_outlined,
                    title: 'Mobile node',
                    subtitle:
                        'Only AckTier peers and approved subnets use the VPN.',
                  ),
                  Text(
                    status == null
                        ? 'VPN: ${tr(context, 'Unknown')}'
                        : tr(context, vpnState),
                  ),
                  Text(
                    '${tr(context, 'Enrollment')}: ${tr(context, status == null ? 'Unknown' : enrollmentState)}',
                  ),
                  Text('${tr(context, 'Saved center URL')}: $server'),
                  if (connected && config != null)
                    for (final family in ['IPv4', 'IPv6'])
                      if (config[family.toLowerCase()]
                          case final String address)
                        Text('$family: ${address.split('/').first}'),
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
          if (status != null && !running && !starting)
            Card(
              child: ExpansionTile(
                initiallyExpanded: !ready,
                title: Text(tr(context, 'Join or update node')),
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
                        LocalNodeEnrollmentCodeField(controller: _code),
                        TextField(
                          controller: _hostname,
                          decoration: InputDecoration(
                            labelText: tr(context, 'Hostname (optional)'),
                          ),
                        ),
                        Text(
                          tr(
                            context,
                            imported
                                ? 'Trust file saved.'
                                : 'Trust file (trusted node or older code)',
                          ),
                        ),
                        ButtonRow(
                          children: [
                            OutlinedButton.icon(
                              onPressed: _busy
                                  ? null
                                  : () => _run(_chooseTrust),
                              icon: const Icon(Icons.file_open_outlined),
                              label: Text(tr(context, 'Choose trust.json')),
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
                        FilledButton(
                          onPressed: _busy ? null : _join,
                          child: Text(
                            tr(
                              context,
                              pending ? 'Retry enrollment' : 'Join network',
                            ),
                          ),
                        ),
                      ],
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
