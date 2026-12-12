import 'dart:async';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import '../services/invite_bundle.dart';
import '../services/trusted_backend.dart';
import 'cockpit_widgets.dart';
import 'policy_acl_visibility.dart';
import 'shared.dart';
import 'theme.dart';

class TrustedDeviceRecords extends StatefulWidget {
  const TrustedDeviceRecords({
    super.key,
    required this.node,
    required this.version,
    required this.active,
    required this.stagedKeys,
    required this.onApprove,
    this.onPendingCountChanged,
    this.showExitInfo = true,
  });

  final TrustedNodeDriver node;
  final int version;
  final bool active;
  final Set<Object?> stagedKeys;
  final ValueChanged<Json>? onApprove;
  final ValueChanged<int>? onPendingCountChanged;
  final bool showExitInfo;

  @override
  State<TrustedDeviceRecords> createState() => _TrustedDeviceRecordsState();
}

class _TrustedDeviceRecordsState extends State<TrustedDeviceRecords> {
  ({List<Json> requests, List<Json> devices})? _records;
  Timer? _poll;
  bool _loading = false;
  String? _rejectingKey;
  Object? _error;

  @override
  void initState() {
    super.initState();
    _updatePolling();
  }

  @override
  void didUpdateWidget(TrustedDeviceRecords oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.active != widget.active) {
      _updatePolling();
    } else if (widget.active && oldWidget.version != widget.version) {
      unawaited(_refresh());
    }
  }

  @override
  void dispose() {
    _poll?.cancel();
    super.dispose();
  }

  void _updatePolling() {
    _poll?.cancel();
    if (!widget.active) return;
    unawaited(_refresh());
    _poll = Timer.periodic(const Duration(seconds: 5), (_) {
      unawaited(_refresh());
    });
  }

  Future<void> _refresh() async {
    if (_loading) return;
    setState(() => _loading = true);
    final node = widget.node;
    try {
      final lists = await Future.wait([
        node.list('requests'),
        node.list('nodes'),
      ]);
      if (!mounted) return;
      final unapprovedCount = lists[0]
          .where((r) => !widget.stagedKeys.contains(r['nodeKey']))
          .length;
      widget.onPendingCountChanged?.call(unapprovedCount);
      setState(() {
        _records = (requests: lists[0], devices: lists[1]);
        _error = null;
      });
    } catch (error) {
      if (mounted) setState(() => _error = error);
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  Future<void> _rejectRequest(Json request) async {
    final nodeKey = '${request['nodeKey'] ?? ''}'.trim();
    if (nodeKey.isEmpty || _rejectingKey != null) return;
    final label = '${request['hostname'] ?? shortKeyFingerprint(nodeKey)}';
    final p = CockpitPalette.of(context);
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: const CockpitPanelHeader(
          icon: Icons.block_rounded,
          title: 'Reject join request',
        ),
        content: Text(
          '$label\n\n${tr(dialogContext, 'Reject and block this device public key so it cannot submit further join requests?')}',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(dialogContext).pop(false),
            child: Text(tr(dialogContext, 'Cancel')),
          ),
          FilledButton.icon(
            onPressed: () => Navigator.of(dialogContext).pop(true),
            style: FilledButton.styleFrom(
              backgroundColor: p.danger,
              foregroundColor: Colors.white,
            ),
            icon: const Icon(Icons.block_rounded, size: 15),
            label: Text(tr(dialogContext, 'Reject')),
          ),
        ],
      ),
    );
    if (confirmed != true || !mounted) return;
    setState(() {
      _rejectingKey = nodeKey;
      _error = null;
    });
    try {
      await widget.node.rejectRequest(nodeKey);
      if (!mounted) return;
      showNotice(context, 'Join request rejected');
      await _refresh();
    } catch (error) {
      if (mounted) setState(() => _error = error);
    } finally {
      if (mounted) setState(() => _rejectingKey = null);
    }
  }

  @override
  Widget build(BuildContext context) {
    final data = _records;
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          spacing: 6,
          children: [
            CockpitPanelHeader(
              icon: Icons.how_to_reg_outlined,
              title: 'Pending requests',
              subtitle: data?.requests.isEmpty == true && _error == null
                  ? 'No pending join requests'
                  : null,
              trailing: OutlinedButton.icon(
                onPressed: _loading ? null : _refresh,
                style: compactCockpitButtonStyle(context),
                icon: const Icon(Icons.refresh_rounded, size: 16),
                label: Text(tr(context, 'Refresh')),
              ),
            ),
            if (_loading && data == null) const LinearProgressIndicator(),
            if (_error case final error?) FailureText(error),
            if (data != null) ...[
              for (final request in data.requests)
                RecordTile(
                  key: ValueKey(request['nodeKey']),
                  compact: true,
                  title: '${request['hostname'] ?? request['nodeKey']}',
                  subtitle: shortKeyFingerprint(request['nodeKey'] as String?),
                  icon: Icons.devices_outlined,
                  trailingBadge: widget.stagedKeys.contains(request['nodeKey'])
                      ? CockpitStatusPill(
                          label: tr(context, 'Added to draft'),
                          tone: PillTone.info,
                          compact: true,
                        )
                      : Wrap(
                          spacing: 6,
                          runSpacing: 6,
                          children: [
                            FilledButton.tonalIcon(
                              onPressed:
                                  _error != null ||
                                      widget.onApprove == null ||
                                      _rejectingKey == request['nodeKey']
                                  ? null
                                  : () => widget.onApprove!(request),
                              style: compactCockpitButtonStyle(context),
                              icon: const Icon(
                                Icons.how_to_reg_outlined,
                                size: 16,
                              ),
                              label: Text(tr(context, 'Approve device')),
                            ),
                            OutlinedButton.icon(
                              onPressed: _rejectingKey == request['nodeKey']
                                  ? null
                                  : () => unawaited(_rejectRequest(request)),
                              style: compactCockpitButtonStyle(context)
                                  .copyWith(
                                    foregroundColor: WidgetStatePropertyAll(
                                      CockpitPalette.of(context).danger,
                                    ),
                                  ),
                              icon: const Icon(Icons.block_rounded, size: 15),
                              label: Text(tr(context, 'Reject')),
                            ),
                          ],
                        ),
                  record: widget.showExitInfo
                      ? request
                      : policyRecordPreview(request),
                ),
              const Divider(height: 8),
              const CockpitPanelHeader(
                icon: Icons.devices_outlined,
                title: 'Registered devices',
              ),
              if (data.devices.isEmpty)
                Text(
                  tr(context, 'No registered devices'),
                  style: Theme.of(context).textTheme.bodySmall,
                )
              else
                for (final device in data.devices)
                  RecordTile(
                    key: ValueKey(device['nodeKey']),
                    compact: true,
                    title:
                        '${device['name'] ?? device['hostname'] ?? device['nodeKey']}',
                    subtitle:
                        '${device['ipv4'] ?? device['ipv6'] ?? shortKeyFingerprint(device['nodeKey'] as String?)}',
                    icon: Icons.devices_outlined,
                    trailingBadge: CockpitStatusPill(
                      label: tr(context, switch (device['online']) {
                        true => 'Online',
                        false => 'Offline',
                        _ => 'Unknown',
                      }),
                      tone: device['online'] == true
                          ? PillTone.ok
                          : PillTone.neutral,
                      dot: true,
                      compact: true,
                    ),
                    record: widget.showExitInfo
                        ? device
                        : policyRecordPreview(device),
                  ),
            ],
          ],
        ),
      ),
    );
  }
}

typedef TrustedDeviceApproval = ({String key, String name, bool publishNow});

Future<TrustedDeviceApproval?> confirmTrustedDevice(
  BuildContext context,
  Json request, {
  bool canPublishNow = true,
}) {
  final key = request['nodeKey'];
  if (key is! String || key.isEmpty) return Future.value(null);
  return showDialog<TrustedDeviceApproval>(
    context: context,
    builder: (context) => _ApproveTrustedDeviceDialog(
      request: request,
      nodeKey: key,
      canPublishNow: canPublishNow,
    ),
  );
}

class _ApproveTrustedDeviceDialog extends StatefulWidget {
  const _ApproveTrustedDeviceDialog({
    required this.request,
    required this.nodeKey,
    required this.canPublishNow,
  });

  final Json request;
  final String nodeKey;
  final bool canPublishNow;

  @override
  State<_ApproveTrustedDeviceDialog> createState() =>
      _ApproveTrustedDeviceDialogState();
}

class _ApproveTrustedDeviceDialogState
    extends State<_ApproveTrustedDeviceDialog> {
  static final _labelPattern = RegExp(
    r'^[a-z0-9](?:[a-z0-9-]{0,48}[a-z0-9])?$',
  );
  final _form = GlobalKey<FormState>();
  final _keyInput = TextEditingController();
  late final TextEditingController _nameInput;
  bool _verifiedVisual = false;

  @override
  void initState() {
    super.initState();
    final hostname = '${widget.request['hostname'] ?? ''}'.trim().toLowerCase();
    final initial = _labelPattern.hasMatch(hostname) && hostname != 'localhost'
        ? hostname
        : '';
    _nameInput = TextEditingController(text: initial);
  }

  @override
  void dispose() {
    _keyInput.dispose();
    _nameInput.dispose();
    super.dispose();
  }

  Future<void> _pasteDeviceKey() async {
    final data = await Clipboard.getData(Clipboard.kTextPlain);
    final raw = data?.text?.trim() ?? '';
    if (raw.isEmpty || !mounted) return;
    _keyInput.text = raw;
  }

  void _submit({required bool publishNow}) {
    if (!_form.currentState!.validate()) return;
    Navigator.pop(context, (
      key: widget.nodeKey,
      name: _nameInput.text.trim().toLowerCase(),
      publishNow: publishNow,
    ));
  }

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final hostHint = '${widget.request['hostname'] ?? ''}'.trim();
    return AlertDialog(
      title: Text(tr(context, 'Approve device')),
      scrollable: true,
      content: SizedBox(
        width: 500,
        child: Form(
          key: _form,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            spacing: 12,
            children: [
              Text(
                tr(
                  context,
                  'Check the public key directly on the device before approving it.',
                ),
              ),
              if (!widget.canPublishNow)
                Text(
                  tr(
                    context,
                    'Review the unpublished policy changes before publishing this approval.',
                  ),
                ),
              Container(
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: p.cardSubtle,
                  borderRadius: BorderRadius.circular(10),
                  border: Border.all(color: p.borderStrong),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  spacing: 6,
                  children: [
                    if (hostHint.isNotEmpty)
                      Text(
                        '${tr(context, 'Hostname')}: $hostHint',
                        style: Theme.of(context).textTheme.labelLarge,
                      ),
                    SelectableText(
                      groupedKeyBlocks(widget.nodeKey),
                      style: TextStyle(
                        fontFamily: 'monospace',
                        fontSize: 12.5,
                        fontWeight: FontWeight.w700,
                        color: p.teal,
                      ),
                    ),
                    SelectableText(
                      widget.nodeKey,
                      style: TextStyle(
                        fontFamily: 'monospace',
                        fontSize: 11.5,
                        color: p.muted,
                      ),
                    ),
                  ],
                ),
              ),
              CheckboxListTile(
                contentPadding: EdgeInsets.zero,
                controlAffinity: ListTileControlAffinity.leading,
                dense: true,
                value: _verifiedVisual,
                onChanged: (v) => setState(() => _verifiedVisual = v == true),
                title: Text(
                  tr(
                    context,
                    'I verified that this public key matches the requesting device',
                  ),
                ),
              ),
              CockpitField(
                controller: _keyInput,
                monospace: true,
                label: tr(
                  context,
                  'Public key from the device (optional if verified above)',
                ),
                suffixIcon: IconButton(
                  tooltip: tr(context, 'Paste'),
                  onPressed: _pasteDeviceKey,
                  icon: const Icon(Icons.content_paste_rounded, size: 18),
                ),
                validator: (value) {
                  final trimmed = value?.trim() ?? '';
                  if (trimmed.isNotEmpty) {
                    return trimmed == widget.nodeKey
                        ? null
                        : tr(context, 'The public keys do not match.');
                  }
                  return _verifiedVisual
                      ? null
                      : tr(
                          context,
                          'Verify the public key above or paste the key from the device.',
                        );
                },
              ),
              CockpitField(
                controller: _nameInput,
                label: tr(context, 'Name'),
                hint: 'device',
                validator: (raw) {
                  final name = (raw ?? '').trim().toLowerCase();
                  return (name.isEmpty ||
                          (_labelPattern.hasMatch(name) && name != 'localhost'))
                      ? null
                      : tr(context, 'Use a valid device hostname.');
                },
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
        OutlinedButton(
          onPressed: () => _submit(publishNow: false),
          child: Text(tr(context, 'Add to policy draft')),
        ),
        if (widget.canPublishNow)
          FilledButton.icon(
            onPressed: () => _submit(publishNow: true),
            icon: const Icon(Icons.verified_user_outlined, size: 16),
            label: Text(tr(context, 'Approve & publish now')),
          ),
      ],
    );
  }
}
