import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/enrollment_trust.dart';
import '../services/local_node.dart';
import 'cockpit_widgets.dart';
import 'local_node_trust_import.dart';
import 'shared.dart';
import 'theme.dart';

class LocalNodeStandby extends StatelessWidget {
  const LocalNodeStandby({
    super.key,
    required this.title,
    required this.message,
    required this.daemonState,
    required this.centerUrl,
    this.signing,
    this.onOpenPolicy,
    this.onFinishTrustedSetup,
    this.onJoin,
    this.onStart,
    this.startLabel = 'Start local daemon',
    required this.onRefresh,
  });

  final String title;
  final String message;
  final String daemonState;
  final String? centerUrl;
  final TrustedNodeIdentity? signing;
  final VoidCallback? onOpenPolicy;
  final VoidCallback? onFinishTrustedSetup;
  final VoidCallback? onJoin;
  final VoidCallback? onStart;
  final String startLabel;
  final VoidCallback? onRefresh;

  @override
  Widget build(BuildContext context) => AppPage(
    children: [
      Card(
        child: Padding(
          padding: const EdgeInsets.all(20),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            spacing: 14,
            children: [
              CockpitPanelHeader(
                icon: signing == null
                    ? Icons.hub_outlined
                    : Icons.verified_user_outlined,
                title: signing == null
                    ? title
                    : signing!.centerUrl == null
                    ? 'Trusted signer found'
                    : 'Network owner paired',
                subtitle: signing == null ? message : 'Manage device access and network policy from this device.',
              ),
              if (signing?.centerUrl case final address?)
                Text('${tr(context, 'Signing center')}: $address'),
              if (signing != null)
                Text(
                  '${tr(context, 'Local network node')}: ${tr(context, title)}',
                ),
              Text(
                '${tr(context, 'Local daemon')}: ${tr(context, daemonState)}',
              ),
              if (signing == null || centerUrl != null)
                Text('${tr(context, 'Saved center URL')}: ${centerUrl ?? '—'}'),
              if (signing != null && message.isNotEmpty)
                Text(tr(context, message)),
              ButtonRow(
                children: [
                  if (onOpenPolicy != null)
                    CockpitActionButton(
                      label: tr(context, 'Manage network'),
                      icon: Icons.policy_outlined,
                      onPressed: onOpenPolicy,
                    ),
                  if (onStart != null)
                    CockpitActionButton(
                      label: tr(context, startLabel),
                      icon: Icons.play_arrow_rounded,
                      onPressed: onStart,
                    ),
                  if (onFinishTrustedSetup != null)
                    OutlinedButton.icon(
                      onPressed: onFinishTrustedSetup,
                      icon: const Icon(Icons.link_rounded),
                      label: Text(tr(context, 'Finish local setup')),
                    ),
                  if (onJoin != null)
                    OutlinedButton.icon(
                      onPressed: onJoin,
                      icon: const Icon(Icons.link_rounded),
                      label: Text(tr(context, 'Join network')),
                    ),
                  TextButton(
                    onPressed: onRefresh,
                    child: Text(tr(context, 'Refresh')),
                  ),
                ],
              ),
            ],
          ),
        ),
      ),
    ],
  );
}

class LocalNodeJoinDialog extends StatefulWidget {
  const LocalNodeJoinDialog({
    super.key,
    required this.serverUrl,
    required this.hostname,
    required this.executable,
    required this.trustStore,
    this.useSigningCenter = false,
  });

  final String serverUrl;
  final String hostname;
  final String executable;
  final EnrollmentTrustStore trustStore;
  final bool useSigningCenter;

  @override
  State<LocalNodeJoinDialog> createState() => _LocalNodeJoinDialogState();
}

class _LocalNodeJoinDialogState extends State<LocalNodeJoinDialog> {
  final _form = GlobalKey<FormState>();
  late final _server = TextEditingController(text: widget.serverUrl);
  late final _hostname = TextEditingController(text: widget.hostname);
  final _key = TextEditingController();

  @override
  void dispose() {
    _server.dispose();
    _hostname.dispose();
    _key.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => AlertDialog(
    title: Text(tr(context, 'Join network')),
    scrollable: true,
    content: SizedBox(
      width: 460,
      child: Form(
        key: _form,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          spacing: 12,
          children: [
            if (widget.useSigningCenter)
              Text('${tr(context, 'Signing center')}: ${widget.serverUrl}')
            else
              TextFormField(
                controller: _server,
                autofocus: true,
                decoration: InputDecoration(
                  labelText: tr(context, 'Node control URL'),
                  hintText: 'https://mesh.example.com:8443',
                ),
                validator: (value) => requiredText(context, value),
              ),
            LocalNodeEnrollmentCodeField(
              controller: _key,
              useSigningTrust: widget.useSigningCenter,
            ),
            TextFormField(
              controller: _hostname,
              decoration: InputDecoration(
                labelText: tr(context, 'Hostname (optional)'),
              ),
            ),
            if (!widget.useSigningCenter)
              LocalNodeTrustFileOption(
                executable: widget.executable,
                store: widget.trustStore,
              ),
          ],
        ),
      ),
    ),
    actions: [
      TextButton(
        onPressed: () => Navigator.pop(context),
        child: Text(tr(context, 'Cancel')),
      ),
      ListenableBuilder(
        listenable: widget.trustStore,
        builder: (context, _) => FilledButton(
          onPressed: widget.trustStore.busy
              ? null
              : () {
                  if (!_form.currentState!.validate()) return;
                  Navigator.pop(context, <String, dynamic>{
                    'serverUrl': _server.text.trim(),
                    if (_key.text.trim().isNotEmpty)
                      'authKey': _key.text.trim(),
                    if (_hostname.text.trim().isNotEmpty)
                      'hostname': _hostname.text.trim(),
                  });
                },
          child: Text(tr(context, 'Join network')),
        ),
      ),
    ],
  );
}

class LocalNodeEnrollmentCodeField extends StatelessWidget {
  const LocalNodeEnrollmentCodeField({
    super.key,
    required this.controller,
    this.useSigningTrust = false,
  });

  final TextEditingController controller;
  final bool useSigningTrust;

  @override
  Widget build(BuildContext context) => TextField(
    controller: controller,
    obscureText: true,
    decoration: InputDecoration(
      labelText: tr(context, 'Enrollment code'),
      hintText: 'ackkey-…',
      helperText: tr(
        context,
        useSigningTrust ? 'This device uses its existing public trust file.' : 'New center-managed codes include trust. Submit the code and wait for approval.',
      ),
      helperMaxLines: 2,
    ),
  );
}
