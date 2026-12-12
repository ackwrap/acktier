import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart'
    show AppFailure, centerOrigin, isNonLoopbackPlainHttpUrl;
import '../services/invite_bundle.dart';
import 'cockpit_widgets.dart';
import 'shared.dart';
import 'theme.dart';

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

class LocalNodeJoinDialog extends StatelessWidget {
  const LocalNodeJoinDialog({
    super.key,
    required this.serverUrl,
    required this.hostname,
    this.useSigningCenter = false,
    this.allowInsecureHttp = false,
    this.onOpenConfig,
  });

  final String serverUrl;
  final String hostname;
  final bool useSigningCenter;
  final bool allowInsecureHttp;
  final VoidCallback? onOpenConfig;

  @override
  Widget build(BuildContext context) => AlertDialog(
    title: Text(tr(context, 'Join network')),
    scrollable: true,
    content: SizedBox(
      width: 480,
      child: LocalNodeJoinForm(
        serverUrl: serverUrl,
        hostname: hostname,
        useSigningCenter: useSigningCenter,
        allowInsecureHttp: allowInsecureHttp,
        autofocus: true,
        smartPaste: false,
        onCancel: () => Navigator.pop(context),
        onOpenConfig: onOpenConfig == null
            ? null
            : () {
                Navigator.pop(context);
                onOpenConfig!();
              },
        onSubmit: (request) {
          Navigator.pop(context, <String, dynamic>{
            'serverUrl': request.serverUrl,
            'authKey': ?request.authKey,
            'hostname': ?request.hostname,
            if (allowInsecureHttp) 'allowInsecureHttp': true,
          });
          return LocalNodeJoinResult.joined;
        },
      ),
    ),
  );
}

/// Submitted values. Only the host should decide how to verify public trust
/// and enroll; do not log this record or its fields.
typedef LocalNodeJoinRequest = ({
  String serverUrl,
  String? hostname,
  String? authKey,
  String? trustJson,
});

enum LocalNodeJoinResult { joined, pendingApproval }

/// Standalone, host-driven enrollment fields and actions. Editing or pasting
/// never submits. An exception from [onSubmit] leaves the form open for retry.
class LocalNodeJoinForm extends StatefulWidget {
  const LocalNodeJoinForm({
    super.key,
    required this.onSubmit,
    this.onCancel,
    this.serverUrl = '',
    this.hostname = '',
    this.suggestHostname = true,
    this.allowInsecureHttp = false,
    this.autofocus = false,
    this.smartPaste = true,
    this.onSmartPaste,
    this.helperText,
    this.showHelperText = true,
    this.useSigningCenter = false,
    this.onOpenConfig,
  });

  final FutureOr<LocalNodeJoinResult> Function(LocalNodeJoinRequest request)
  onSubmit;
  final VoidCallback? onCancel;
  final String serverUrl;
  final String hostname;
  final bool suggestHostname;
  final bool allowInsecureHttp;
  final bool autofocus;
  final bool smartPaste;

  /// Override clipboard interpretation, without sending or storing the input.
  final FutureOr<ParsedJoinInput> Function(String raw)? onSmartPaste;

  /// Host-localized help below the enrollment code. Null keeps the default.
  final String? helperText;

  /// Whether to show the enrollment code help, including any [helperText].
  final bool showHelperText;

  /// When true, [serverUrl] is fixed and supplied by the host.
  final bool useSigningCenter;
  final VoidCallback? onOpenConfig;

  @override
  State<LocalNodeJoinForm> createState() => _LocalNodeJoinFormState();
}

class _LocalNodeJoinFormState extends State<LocalNodeJoinForm> {
  final _form = GlobalKey<FormState>();
  late final _server = TextEditingController(text: widget.serverUrl);
  late final _hostname = TextEditingController(text: widget.hostname);
  final _key = TextEditingController();
  late final String? _suggestedHost = widget.suggestHostname
      ? suggestedDeviceHostname()
      : null;
  String? _trustJson;
  String? _error;
  LocalNodeJoinResult? _result;
  bool _busy = false;
  late (String, String, String) _lastFields;

  @override
  void initState() {
    super.initState();
    _lastFields = (_server.text, _hostname.text, _key.text);
    _server.addListener(_onFieldChanged);
    _hostname.addListener(_onFieldChanged);
    _key.addListener(_onFieldChanged);
  }

  void _onFieldChanged() {
    final fields = (_server.text, _hostname.text, _key.text);
    if (fields == _lastFields) return;
    final addressChanged = fields.$1 != _lastFields.$1;
    _lastFields = fields;
    if (!mounted || _busy) return;
    if (addressChanged && widget.smartPaste) _key.clear();
    setState(() {
      if (addressChanged) _trustJson = null;
      _error = null;
      _result = null;
    });
  }

  @override
  void dispose() {
    _server.dispose();
    _hostname.dispose();
    _key.dispose();
    super.dispose();
  }

  Future<void> _paste(String raw) async {
    if (_busy) return;
    setState(() => _busy = true);
    try {
      final parse = widget.onSmartPaste;
      final parsed = parse == null
          ? parseSmartJoinInput(raw)
          : await parse(raw);
      if (!mounted) return;
      if (parsed.isEmpty ||
          (widget.useSigningCenter &&
              parsed.serverUrl != null &&
              centerOrigin(
                    parsed.serverUrl!,
                    allowInsecureHttp: widget.allowInsecureHttp,
                  ) !=
                  centerOrigin(
                    widget.serverUrl,
                    allowInsecureHttp: widget.allowInsecureHttp,
                  ))) {
        setState(() => _error = 'Could not use the pasted join input.');
        return;
      }
      if (parsed.serverUrl case final url? when !widget.useSigningCenter) {
        _server.text = url;
      }
      if (parsed.serverUrl != null || parsed.authKey != null) {
        _key.text = parsed.authKey ?? '';
      }
      setState(() {
        _trustJson = parsed.trustJson;
        _error = null;
        _result = null;
      });
    } on Object {
      if (mounted) {
        setState(() => _error = 'Could not use the pasted join input.');
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _submit() async {
    if (_busy || !_form.currentState!.validate()) return;
    setState(() {
      _busy = true;
      _error = null;
      _result = null;
    });
    try {
      final result = await widget.onSubmit((
        serverUrl: (widget.useSigningCenter ? widget.serverUrl : _server.text)
            .trim(),
        hostname: _hostname.text.trim().isEmpty ? null : _hostname.text.trim(),
        authKey: _key.text.trim().isEmpty ? null : _key.text.trim(),
        trustJson: _trustJson,
      ));
      if (!mounted) return;
      _key.clear();
      setState(() {
        _trustJson = null;
        _result = result;
      });
    } on Object {
      // A backend exception may contain credentials. Never render or log it.
      if (mounted) {
        setState(() => _error = 'Join failed. Check the details and retry.');
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final codeEmpty = _key.text.trim().isEmpty;
    final blockedPlainHttp =
        !widget.useSigningCenter &&
        !widget.allowInsecureHttp &&
        isNonLoopbackPlainHttpUrl(_server.text);
    return Form(
      key: _form,
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        spacing: 12,
        children: [
          if (widget.useSigningCenter)
            CockpitInsetBox(
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 9),
              child: CockpitMetaRow(
                label: 'Signing center',
                value: widget.serverUrl,
                monospace: true,
              ),
            )
          else
            CockpitField(
              controller: _server,
              autofocus: widget.autofocus,
              enabled: !_busy,
              monospace: true,
              label: tr(context, 'Node control URL'),
              hint: widget.allowInsecureHttp
                  ? 'http://mesh.example.com:8080'
                  : 'https://mesh.example.com:8443',
              prefixIcon: const Icon(Icons.dns_outlined, size: 18),
              validator: (value) {
                final missing = requiredText(context, value);
                if (missing != null) return missing;
                if (!widget.allowInsecureHttp &&
                    isNonLoopbackPlainHttpUrl(value!)) {
                  return tr(
                    context,
                    'Plaintext HTTP requires enabling "Allow plaintext HTTP (lab only)" in Config.',
                  );
                }
                if (widget.smartPaste) {
                  try {
                    centerOrigin(
                      value!,
                      allowInsecureHttp: widget.allowInsecureHttp,
                    );
                  } on AppFailure {
                    return tr(
                      context,
                      'Enter an HTTPS URL. HTTP is allowed only on loopback.',
                    );
                  }
                }
                return null;
              },
            ),
          if (blockedPlainHttp) ...[
            CockpitNoticeBanner(
              tone: PillTone.warn,
              message: tr(
                context,
                'Plaintext HTTP requires enabling "Allow plaintext HTTP (lab only)" in Config.',
              ),
            ),
            if (widget.onOpenConfig != null)
              Align(
                alignment: AlignmentDirectional.centerStart,
                child: OutlinedButton.icon(
                  onPressed: _busy ? null : widget.onOpenConfig,
                  icon: const Icon(Icons.tune_rounded, size: 15),
                  label: Text(tr(context, 'Go to Config')),
                ),
              ),
          ],
          LocalNodeEnrollmentCodeField(
            controller: _key,
            useSigningTrust: widget.useSigningCenter,
            helperText: widget.helperText,
            showHelperText: widget.showHelperText,
            enabled: !_busy,
            onSmartPaste: widget.smartPaste ? _paste : null,
          ),
          if (_trustJson != null) ...[
            CockpitNoticeBanner(message: tr(context, 'Public trust included')),
            Align(
              alignment: AlignmentDirectional.centerStart,
              child: TextButton(
                onPressed: _busy
                    ? null
                    : () => setState(() => _trustJson = null),
                child: Text(tr(context, 'Remove')),
              ),
            ),
          ],
          CockpitField(
            controller: _hostname,
            enabled: !_busy,
            label: tr(context, 'Hostname (optional)'),
            suffixIcon:
                !_busy &&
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
          if (_error case final message?)
            CockpitNoticeBanner(
              tone: PillTone.danger,
              message: tr(context, message),
            ),
          if (_result case final result?)
            CockpitNoticeBanner(
              tone: result == LocalNodeJoinResult.joined
                  ? PillTone.ok
                  : PillTone.info,
              message: tr(
                context,
                result == LocalNodeJoinResult.joined
                    ? 'Joined network'
                    : 'Pending approval',
              ),
            ),
          Wrap(
            alignment: WrapAlignment.end,
            spacing: 8,
            runSpacing: 8,
            children: [
              if (widget.onCancel != null)
                TextButton(
                  onPressed: _busy ? null : widget.onCancel,
                  child: Text(tr(context, 'Cancel')),
                ),
              FilledButton(
                onPressed: _busy || _result != null ? null : _submit,
                child: Text(
                  tr(
                    context,
                    !widget.useSigningCenter && codeEmpty
                        ? 'Submit join request'
                        : 'Join network',
                  ),
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }
}

class LocalNodeEnrollmentCodeField extends StatefulWidget {
  const LocalNodeEnrollmentCodeField({
    super.key,
    required this.controller,
    this.useSigningTrust = false,
    this.onSmartPaste,
    this.helperText,
    this.showHelperText = true,
    this.enabled = true,
  });

  final TextEditingController controller;
  final bool useSigningTrust;
  final Future<void> Function(String raw)? onSmartPaste;
  final bool enabled;

  /// Host-localized help for all code and signing states. Null uses the
  /// built-in localized help; a blank string reserves no space.
  final String? helperText;

  /// Set to false to hide both built-in and custom help.
  final bool showHelperText;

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
    if (raw.isEmpty || !mounted || !widget.enabled) return;
    if (widget.onSmartPaste != null) {
      await widget.onSmartPaste!(raw);
    } else {
      widget.controller.text = raw;
    }
  }

  String? _helperText(BuildContext context) {
    if (!widget.showHelperText) return null;
    final custom = widget.helperText;
    if (custom != null) return custom.trim().isEmpty ? null : custom;
    return widget.useSigningTrust
        ? tr(
            context,
            'This device is paired as the signing node for this center.',
          )
        : widget.controller.text.trim().isEmpty
        ? tr(
            context,
            'Leave the code blank to submit a code-less join request. Once approved, the node starts and connects automatically.',
          )
        : tr(
            context,
            'Enter the enrollment code to join. If approval is required, the node comes online automatically once approved.',
          );
  }

  @override
  Widget build(BuildContext context) {
    return CockpitField(
      controller: widget.controller,
      enabled: widget.enabled,
      obscureText: _obscure,
      autocorrect: false,
      enableSuggestions: false,
      monospace: true,
      label: tr(context, 'Enrollment code (optional)'),
      hint: 'ackkey-…',
      helperText: _helperText(context),
      suffixIcon: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          IconButton(
            tooltip: tr(context, 'Paste'),
            onPressed: widget.enabled ? _paste : null,
            icon: const Icon(Icons.content_paste_rounded, size: 18),
          ),
          IconButton(
            tooltip: tr(context, _obscure ? 'Show password' : 'Hide password'),
            onPressed: widget.enabled
                ? () => setState(() => _obscure = !_obscure)
                : null,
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
