import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/enrollment_trust.dart';
import '../services/invite_bundle.dart';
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
    this.nodeKey,
    this.pendingApproval = false,
    this.enrolled = false,
    this.autoChecking = false,
    this.signing,
    this.onOpenPolicy,
    this.onFinishTrustedSetup,
    this.onJoin,
    this.onCheckApproval,
    this.onStart,
    this.startLabel = 'Start local daemon',
    required this.onRefresh,
  });

  final String title;
  final String message;
  final String daemonState;
  final String? centerUrl;
  final String? nodeKey;
  final bool pendingApproval;
  final bool enrolled;
  final bool autoChecking;
  final TrustedNodeIdentity? signing;
  final VoidCallback? onOpenPolicy;
  final VoidCallback? onFinishTrustedSetup;
  final VoidCallback? onJoin;
  final VoidCallback? onCheckApproval;
  final VoidCallback? onStart;
  final String startLabel;
  final VoidCallback? onRefresh;

  @override
  Widget build(BuildContext context) {
    final step = enrolled ? 2 : (pendingApproval ? 1 : 0);
    final hasNodeKey = nodeKey != null && nodeKey!.trim().isNotEmpty;

    return AppPage(
      children: [
        CockpitSectionCard(
          padding: const EdgeInsets.all(20),
          spacing: 14,
          icon: signing == null
              ? Icons.hub_outlined
              : Icons.verified_user_outlined,
          title: signing == null
              ? title
              : signing!.centerUrl == null
              ? 'Trusted signer found'
              : 'Network owner paired',
          subtitle: signing == null
              ? message
              : 'Manage device access and network policy from this device.',
          trailing: pendingApproval && autoChecking
              ? CockpitStatusPill(
                  label: tr(context, 'Auto-checking approval'),
                  tone: PillTone.info,
                  dot: true,
                  compact: true,
                )
              : null,
          children: [
            if (signing == null)
              NodeOnboardingStepper(
                activeStep: step,
                step3Label: 'Start daemon',
              ),
            CockpitInsetBox(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                spacing: 8,
                children: [
                  if (signing?.centerUrl case final address?)
                    CockpitMetaRow(
                      label: 'Signing center',
                      value: address,
                      monospace: true,
                      copyable: true,
                    ),
                  if (signing != null)
                    CockpitMetaRow(
                      label: 'Local network node',
                      value: tr(context, title),
                      divider: signing?.centerUrl != null,
                    ),
                  CockpitMetaRow(
                    label: 'Local daemon',
                    value: tr(context, daemonState),
                    divider: signing != null,
                  ),
                  if (signing == null || centerUrl != null)
                    CockpitMetaRow(
                      label: 'Saved center URL',
                      value: centerUrl ?? '—',
                      monospace: centerUrl != null,
                      copyable: centerUrl != null,
                      divider: true,
                    ),
                ],
              ),
            ),
            if (signing != null && message.isNotEmpty)
              CockpitNoticeBanner(message: tr(context, message)),
            if (hasNodeKey)
              DevicePublicKeyBanner(
                nodeKey: nodeKey!,
                highlight: pendingApproval,
              ),
            if (pendingApproval)
              CockpitNoticeBanner(
                tone: PillTone.warn,
                message: tr(
                  context,
                  'Share the public key above with the network administrator. Once approved, this node unlocks automatically.',
                ),
              ),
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
                if (onCheckApproval != null)
                  CockpitActionButton(
                    label: tr(context, 'Check approval now'),
                    icon: Icons.verified_outlined,
                    onPressed: onCheckApproval,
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
      ],
    );
  }
}

class NodeOnboardingStepper extends StatelessWidget {
  const NodeOnboardingStepper({
    super.key,
    required this.activeStep,
    required this.step3Label,
  });

  final int activeStep;
  final String step3Label;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final steps = [
      (index: 0, label: tr(context, '1. Submit join')),
      (index: 1, label: tr(context, '2. Owner approval')),
      (index: 2, label: '3. ${tr(context, step3Label)}'),
    ];
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      decoration: BoxDecoration(
        color: p.cardSubtle,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: p.border),
      ),
      child: Wrap(
        spacing: 12,
        runSpacing: 8,
        crossAxisAlignment: WrapCrossAlignment.center,
        children: [
          for (final item in steps)
            Row(
              mainAxisSize: MainAxisSize.min,
              spacing: 6,
              children: [
                Icon(
                  item.index < activeStep
                      ? Icons.check_circle_rounded
                      : (item.index == activeStep
                            ? Icons.radio_button_checked_rounded
                            : Icons.radio_button_unchecked_rounded),
                  size: 16,
                  color: item.index < activeStep
                      ? p.ok
                      : (item.index == activeStep ? p.teal : p.muted),
                ),
                Text(
                  item.label,
                  style: Theme.of(context).textTheme.labelMedium?.copyWith(
                    fontWeight: item.index == activeStep
                        ? FontWeight.w700
                        : FontWeight.w500,
                    color: item.index <= activeStep ? p.ink : p.muted,
                  ),
                ),
              ],
            ),
        ],
      ),
    );
  }
}

class DevicePublicKeyBanner extends StatelessWidget {
  const DevicePublicKeyBanner({
    super.key,
    required this.nodeKey,
    this.highlight = false,
  });

  final String nodeKey;
  final bool highlight;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    return CockpitInsetBox(
      tone: highlight ? PillTone.ok : PillTone.neutral,
      borderColor: highlight ? p.teal.withValues(alpha: .4) : null,
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      child: Row(
        children: [
          Icon(Icons.fingerprint_rounded, size: 18, color: p.teal),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              spacing: 2,
              children: [
                Text(
                  tr(context, 'This device public key'),
                  style: Theme.of(context).textTheme.labelSmall
                      ?.copyWith(color: p.muted, fontWeight: FontWeight.w600),
                ),
                SelectableText(
                  groupedKeyBlocks(nodeKey),
                  style: const TextStyle(
                    fontFamily: 'monospace',
                    fontSize: 12,
                    fontWeight: FontWeight.w700,
                  ),
                ),
              ],
            ),
          ),
          IconButton(
            tooltip: tr(context, 'Copy public key'),
            onPressed: () async {
              await Clipboard.setData(ClipboardData(text: nodeKey));
              if (context.mounted) showNotice(context, 'Copied');
            },
            icon: const Icon(Icons.copy_rounded, size: 17),
          ),
        ],
      ),
    );
  }
}

/// Shared helper to parse & apply pasted invite commands/bundles into enrollment fields.
Future<bool> applySmartJoinText(
  BuildContext context,
  String raw, {
  required String executable,
  required EnrollmentTrustStore trustStore,
  required TextEditingController authKeyController,
  TextEditingController? serverController,
  bool importTrust = true,
}) async {
  if (trustStore.busy) return false;
  final parsed = parseSmartJoinInput(raw);
  if (parsed.isEmpty) {
    showNotice(context, 'Invalid enrollment details');
    return false;
  }
  final trust = importTrust ? parsed.trustJson : null;
  if (trust != null) {
    await trustStore.importText(executable, trust);
    if (!context.mounted || trustStore.error != null) return false;
  }
  if (parsed.serverUrl != null && serverController != null) {
    serverController.text = parsed.serverUrl!;
  }
  if (parsed.authKey != null) {
    authKeyController.text = parsed.authKey!;
  }
  showNotice(
    context,
    trust != null
        ? 'Invite applied (URL, code & trust)'
        : 'Pasted enrollment details',
  );
  return true;
}

String? suggestedDeviceHostname() {
  try {
    final raw = Platform.localHostname
        .trim()
        .toLowerCase()
        .replaceAll(RegExp(r'[^a-z0-9-]+'), '-')
        .replaceAll(RegExp(r'-{2,}'), '-')
        .replaceAll(RegExp(r'^-+|-+$'), '');
    if (raw.isEmpty || raw == 'localhost') return null;
    return raw.length > 48 ? raw.substring(0, 48) : raw;
  } on Object {
    return null;
  }
}

class LocalNodeJoinDialog extends StatefulWidget {
  const LocalNodeJoinDialog({
    super.key,
    required this.serverUrl,
    required this.hostname,
    required this.executable,
    required this.trustStore,
    this.useSigningCenter = false,
    this.offerAutoStart = false,
  });

  final String serverUrl;
  final String hostname;
  final String executable;
  final EnrollmentTrustStore trustStore;
  final bool useSigningCenter;
  final bool offerAutoStart;

  @override
  State<LocalNodeJoinDialog> createState() => _LocalNodeJoinDialogState();
}

class _LocalNodeJoinDialogState extends State<LocalNodeJoinDialog> {
  final _form = GlobalKey<FormState>();
  late final _server = TextEditingController(text: widget.serverUrl);
  late final _hostname = TextEditingController(text: widget.hostname);
  final _key = TextEditingController();
  late bool _autoStart = widget.offerAutoStart;
  late final String? _suggestedHost = suggestedDeviceHostname();

  @override
  void initState() {
    super.initState();
    _key.addListener(_onKeyChanged);
  }

  void _onKeyChanged() {
    if (mounted) setState(() {});
  }

  @override
  void dispose() {
    _key.removeListener(_onKeyChanged);
    _server.dispose();
    _hostname.dispose();
    _key.dispose();
    super.dispose();
  }

  Future<void> _handleSmartPaste(String raw) => applySmartJoinText(
    context,
    raw,
    executable: widget.executable,
    trustStore: widget.trustStore,
    authKeyController: _key,
    serverController: widget.useSigningCenter ? null : _server,
    importTrust: !widget.useSigningCenter,
  );

  @override
  Widget build(BuildContext context) {
    final embeddedTrust = hasEmbeddedTrustSuffix(_key.text);
    return AlertDialog(
      title: Row(
        children: [
          Expanded(child: Text(tr(context, 'Join network'))),
          if (!widget.useSigningCenter)
            TextButton.icon(
              onPressed: () async {
                final clip = await Clipboard.getData(Clipboard.kTextPlain);
                final text = clip?.text?.trim() ?? '';
                if (text.isEmpty || !mounted) return;
                await _handleSmartPaste(text);
              },
              icon: const Icon(Icons.content_paste_go_rounded, size: 16),
              label: Text(tr(context, 'Paste invite')),
            ),
        ],
      ),
      scrollable: true,
      content: SizedBox(
        width: 480,
        child: Form(
          key: _form,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            spacing: 12,
            children: [
              if (widget.useSigningCenter)
                CockpitInsetBox(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 12,
                    vertical: 9,
                  ),
                  child: CockpitMetaRow(
                    label: 'Signing center',
                    value: widget.serverUrl,
                    monospace: true,
                  ),
                )
              else
                CockpitField(
                  controller: _server,
                  autofocus: true,
                  monospace: true,
                  label: tr(context, 'Node control URL'),
                  hint: 'https://mesh.example.com:8443',
                  prefixIcon: const Icon(Icons.dns_outlined, size: 18),
                  validator: (value) => requiredText(context, value),
                ),
              LocalNodeEnrollmentCodeField(
                controller: _key,
                useSigningTrust: widget.useSigningCenter,
                onSmartPaste: _handleSmartPaste,
              ),
              CockpitField(
                controller: _hostname,
                label: tr(context, 'Hostname (optional)'),
                suffixIcon:
                    _hostname.text.isEmpty &&
                        _suggestedHost != null &&
                        _suggestedHost.isNotEmpty
                    ? TextButton(
                        onPressed: () =>
                            setState(() => _hostname.text = _suggestedHost),
                        child: Text(_suggestedHost),
                      )
                    : null,
              ),
              if (!widget.useSigningCenter && !embeddedTrust)
                LocalNodeTrustFileOption(
                  executable: widget.executable,
                  store: widget.trustStore,
                ),
              if (widget.offerAutoStart)
                CockpitSwitchTile(
                  framed: false,
                  title: tr(
                    context,
                    'Start local daemon automatically once approved',
                  ),
                  value: _autoStart,
                  onChanged: (v) => setState(() => _autoStart = v),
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
                    final serverUrl = widget.useSigningCenter
                        ? widget.serverUrl
                        : _server.text;
                    Navigator.pop(context, <String, dynamic>{
                      'serverUrl': serverUrl.trim(),
                      if (_key.text.trim().isNotEmpty)
                        'authKey': _key.text.trim(),
                      if (_hostname.text.trim().isNotEmpty)
                        'hostname': _hostname.text.trim(),
                      'autoStart': _autoStart,
                    });
                  },
            child: Text(
              tr(
                context,
                !widget.useSigningCenter && _key.text.trim().isEmpty
                    ? 'Submit join request'
                    : 'Join network',
              ),
            ),
          ),
        ),
      ],
    );
  }
}

class LocalNodeEnrollmentCodeField extends StatefulWidget {
  const LocalNodeEnrollmentCodeField({
    super.key,
    required this.controller,
    this.useSigningTrust = false,
    this.onSmartPaste,
  });

  final TextEditingController controller;
  final bool useSigningTrust;
  final Future<void> Function(String raw)? onSmartPaste;

  @override
  State<LocalNodeEnrollmentCodeField> createState() =>
      _LocalNodeEnrollmentCodeFieldState();
}

class _LocalNodeEnrollmentCodeFieldState
    extends State<LocalNodeEnrollmentCodeField> {
  bool _obscure = true;

  @override
  void initState() {
    super.initState();
    widget.controller.addListener(_changed);
  }

  @override
  void didUpdateWidget(covariant LocalNodeEnrollmentCodeField oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.controller != widget.controller) {
      oldWidget.controller.removeListener(_changed);
      widget.controller.addListener(_changed);
    }
  }

  @override
  void dispose() {
    widget.controller.removeListener(_changed);
    super.dispose();
  }

  void _changed() {
    if (mounted) setState(() {});
  }

  Future<void> _paste() async {
    final clip = await Clipboard.getData(Clipboard.kTextPlain);
    final raw = clip?.text?.trim() ?? '';
    if (raw.isEmpty || !mounted) return;
    if (widget.onSmartPaste != null) {
      await widget.onSmartPaste!(raw);
    } else {
      final parsed = parseSmartJoinInput(raw);
      if (parsed.authKey case final key?) {
        widget.controller.text = key;
      } else {
        showNotice(context, 'Invalid enrollment details');
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final bundled = hasEmbeddedTrustSuffix(widget.controller.text);
    final helper = widget.useSigningTrust
        ? tr(context, 'This device uses its existing public trust file.')
        : widget.controller.text.trim().isEmpty
        ? tr(
            context,
            'Leave the code blank to request approval using imported network trust.',
          )
        : bundled
        ? tr(
            context,
            'Bundled network trust detected in this code — no separate trust.json needed.',
          )
        : tr(
            context,
            'New center-managed codes include trust. Submit the code and wait for approval.',
          );

    return CockpitField(
      controller: widget.controller,
      obscureText: _obscure,
      autocorrect: false,
      enableSuggestions: false,
      monospace: true,
      label: tr(context, 'Enrollment code (optional)'),
      hint: 'ackkey-…',
      helperText: helper,
      helperStyle: bundled
          ? TextStyle(color: p.ok, fontWeight: FontWeight.w600)
          : null,
      suffixIcon: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          IconButton(
            tooltip: tr(context, 'Paste'),
            onPressed: _paste,
            icon: const Icon(Icons.content_paste_rounded, size: 18),
          ),
          IconButton(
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
        ],
      ),
    );
  }
}
