import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import '../services/invite_bundle.dart';
import 'cockpit_controls.dart';
import 'cockpit_widgets.dart';
import 'shared.dart';
import 'theme.dart';

class EnrollmentPage extends StatefulWidget {
  const EnrollmentPage({
    super.key,
    required this.list,
    required this.create,
    required this.revoke,
    this.createDirect,
    this.joinServerHint,
    this.trustJson,
    this.onExportTrust,
  });

  final Future<List<Json>> Function() list;
  final Future<Json> Function(String, int, bool) create;
  final Future<Json> Function(String, int)? createDirect;
  final Future<void> Function(String) revoke;
  final String? joinServerHint;
  final String? trustJson;
  final VoidCallback? onExportTrust;

  @override
  State<EnrollmentPage> createState() => _EnrollmentPageState();
}

class _EnrollmentPageState extends State<EnrollmentPage> {
  String _query = '';
  String _filter = 'all';

  @override
  Widget build(BuildContext context) => DataPage<List<Json>>(
    title: 'Enrollment',
    description: 'Create or revoke codes used to enroll devices.',
    desktopPanel: false,
    load: widget.list,
    builder: (context, keys, run, busy) {
      final activeCount = keys.where((k) => !_isInactive(k)).length;
      final revokedCount = keys.length - activeCount;
      final reusableCount = keys.where((k) => k['reusable'] == true).length;

      final q = _query.trim().toLowerCase();
      final filtered = keys
          .where((k) {
            final inactive = _isInactive(k);
            if (_filter == 'active' && inactive) return false;
            if (_filter == 'inactive' && !inactive) return false;
            if (q.isEmpty) return true;
            final hay =
                '${k['label'] ?? ''} ${k['id'] ?? ''} ${k['state'] ?? ''}'
                    .toLowerCase();
            return hay.contains(q);
          })
          .toList(growable: false);

      final hasTrust =
          widget.trustJson != null && widget.trustJson!.trim().isNotEmpty;

      return [
        CockpitResponsiveGrid(
          minItemWidth: 200,
          maxColumns: 3,
          children: [
            CockpitKpiCard(
              icon: Icons.vpn_key_outlined,
              label: tr(context, 'Active enrollment codes'),
              value: '$activeCount',
              tone: activeCount > 0 ? PillTone.ok : PillTone.neutral,
              subtitle: '${keys.length} ${tr(context, 'total keys')}',
            ),
            CockpitKpiCard(
              icon: Icons.repeat_rounded,
              label: tr(context, 'Reusable'),
              value: '$reusableCount',
              tone: PillTone.info,
              subtitle: tr(context, 'Multi-device join keys'),
            ),
            CockpitKpiCard(
              icon: Icons.block_rounded,
              label: tr(context, 'Revoked or expired'),
              value: '$revokedCount',
              tone: revokedCount > 0 ? PillTone.warn : PillTone.neutral,
              subtitle: tr(context, 'Inactive historical keys'),
            ),
          ],
        ),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(18),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 14,
              children: [
                Wrap(
                  alignment: WrapAlignment.spaceBetween,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  spacing: 12,
                  runSpacing: 10,
                  children: [
                    Wrap(
                      spacing: 8,
                      runSpacing: 8,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: [
                        CockpitActionButton(
                          label: tr(context, 'Create enrollment code'),
                          icon: Icons.add_rounded,
                          onPressed: busy
                              ? null
                              : () => run(() async {
                                  final fields =
                                      await showDialog<
                                        ({
                                          String label,
                                          int hours,
                                          bool reusable,
                                          bool direct,
                                        })
                                      >(
                                        context: context,
                                        builder: (_) => _EnrollmentForm(
                                          allowDirect:
                                              widget.createDirect != null,
                                        ),
                                      );
                                  if (fields == null || !context.mounted) {
                                    return;
                                  }
                                  final result = fields.direct
                                      ? await widget.createDirect!(
                                          fields.label,
                                          fields.hours,
                                        )
                                      : await widget.create(
                                          fields.label,
                                          fields.hours,
                                          fields.reusable,
                                        );
                                  if (!context.mounted) return;
                                  final keyValue = result['key'] as String;
                                  final serverArg =
                                      widget.joinServerHint ??
                                      '<CENTER_NODE_URL>';
                                  final invite = widget.joinServerHint == null
                                      ? null
                                      : formatClientInvite(
                                          serverUrl: widget.joinServerHint!,
                                          authKey: keyValue,
                                          trustJson: widget.trustJson,
                                        );
                                  await showCreatedEnrollmentDialog(
                                    context,
                                    code: keyValue,
                                    commandHint: hasTrust
                                        ? 'acktierd up --server "$serverArg" --auth-key "$keyValue" --owner-trust trust.json'
                                        : 'acktierd up --server "$serverArg" --auth-key "$keyValue"',
                                    clientInvite: invite,
                                  );
                                }),
                        ),
                        if (hasTrust)
                          OutlinedButton.icon(
                            onPressed: () async {
                              await Clipboard.setData(
                                ClipboardData(text: widget.trustJson!),
                              );
                              if (context.mounted) {
                                showNotice(context, 'Copied trust.json');
                              }
                            },
                            style: compactCockpitButtonStyle(context),
                            icon: const Icon(Icons.copy_rounded, size: 15),
                            label: Text(tr(context, 'Copy trust.json')),
                          ),
                        if (hasTrust && widget.onExportTrust != null)
                          OutlinedButton.icon(
                            onPressed: widget.onExportTrust,
                            style: compactCockpitButtonStyle(context),
                            icon: const Icon(Icons.download_rounded, size: 15),
                            label: Text(tr(context, 'Save trust.json')),
                          ),
                      ],
                    ),
                    Wrap(
                      spacing: 10,
                      runSpacing: 8,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: [
                        CockpitSegmentedBar<String>(
                          compact: true,
                          selected: _filter,
                          options: [
                            (value: 'all', label: tr(context, 'All')),
                            (value: 'active', label: tr(context, 'Active')),
                            (value: 'inactive', label: tr(context, 'Inactive')),
                          ],
                          onSelected: (next) => setState(() => _filter = next),
                        ),
                        CockpitSearchField(
                          value: _query,
                          hint: 'Search by label or ID',
                          width: 220,
                          onChanged: (v) => setState(() => _query = v),
                        ),
                      ],
                    ),
                  ],
                ),
                if (filtered.isEmpty)
                  const EmptyState(icon: Icons.key_outlined)
                else
                  Column(
                    children: [
                      for (final key in filtered) ...[
                        const Divider(height: 1),
                        _EnrollmentRow(
                          record: key,
                          busy: busy,
                          onRevoke:
                              _isInactive(key) &&
                                  !(key['direct'] == true &&
                                      key['state'] == 'used')
                              ? null
                              : () => run(() async {
                                  if (await confirm(
                                    context,
                                    'Revoke enrollment code',
                                  )) {
                                    await widget.revoke(key['id'] as String);
                                  }
                                }),
                        ),
                      ],
                    ],
                  ),
              ],
            ),
          ),
        ),
      ];
    },
  );

  bool _isInactive(Json key) =>
      key['revoked'] == true ||
      key['state'] == 'revoked' ||
      key['state'] == 'expired' ||
      key['state'] == 'used';
}

Future<void> showCreatedEnrollmentDialog(
  BuildContext context, {
  required String code,
  String? commandHint,
  String? clientInvite,
}) => showDialog<void>(
  context: context,
  builder: (context) {
    final p = CockpitPalette.of(context);
    return AlertDialog(
      title: Text(tr(context, 'Enrollment code')),
      content: SizedBox(
        width: 520,
        child: SingleChildScrollView(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            mainAxisSize: MainAxisSize.min,
            spacing: 12,
            children: [
              Container(
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: p.cardSubtle,
                  borderRadius: BorderRadius.circular(10),
                  border: Border.all(color: p.borderStrong),
                ),
                child: SelectableText(
                  code,
                  style: const TextStyle(fontFamily: 'monospace', fontSize: 13),
                ),
              ),
              if (clientInvite != null)
                Container(
                  padding: const EdgeInsets.all(12),
                  decoration: BoxDecoration(
                    color: p.okSoft,
                    borderRadius: BorderRadius.circular(10),
                    border: Border.all(color: p.ok.withValues(alpha: .3)),
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    spacing: 8,
                    children: [
                      Row(
                        spacing: 8,
                        children: [
                          Icon(Icons.bolt_rounded, size: 18, color: p.ok),
                          Expanded(
                            child: Text(
                              tr(context, 'One-paste client invite'),
                              style: Theme.of(context).textTheme.titleSmall
                                  ?.copyWith(color: p.ok),
                            ),
                          ),
                        ],
                      ),
                      Text(
                        tr(
                          context,
                          'Bundles server URL, enrollment code, and public trust so desktop or mobile clients can paste once to join.',
                        ),
                        style: Theme.of(context).textTheme.bodySmall,
                      ),
                      Align(
                        alignment: AlignmentDirectional.centerStart,
                        child: FilledButton.icon(
                          onPressed: () async {
                            await Clipboard.setData(
                              ClipboardData(text: clientInvite),
                            );
                            if (context.mounted) {
                              showNotice(context, 'Copied client invite');
                            }
                          },
                          icon: const Icon(Icons.copy_all_rounded, size: 16),
                          label: Text(tr(context, 'Copy client invite')),
                        ),
                      ),
                    ],
                  ),
                ),
              if (commandHint != null) ...[
                Text(
                  tr(context, 'One-line join command'),
                  style: Theme.of(context).textTheme.labelMedium,
                ),
                Container(
                  padding: const EdgeInsets.all(12),
                  decoration: BoxDecoration(
                    color: p.cardSubtle,
                    borderRadius: BorderRadius.circular(10),
                    border: Border.all(color: p.border),
                  ),
                  child: SelectableText(
                    commandHint,
                    style: const TextStyle(
                      fontFamily: 'monospace',
                      fontSize: 12,
                    ),
                  ),
                ),
              ],
            ],
          ),
        ),
      ),
      actions: [
        if (commandHint != null)
          OutlinedButton.icon(
            onPressed: () async {
              await Clipboard.setData(ClipboardData(text: commandHint));
              if (!context.mounted) return;
              showNotice(context, 'Copied');
            },
            icon: const Icon(Icons.terminal_rounded, size: 16),
            label: Text(tr(context, 'Copy join command')),
          ),
        TextButton.icon(
          onPressed: () async {
            await Clipboard.setData(ClipboardData(text: code));
            if (!context.mounted) return;
            showNotice(context, 'Copied');
          },
          icon: const Icon(Icons.copy_rounded, size: 16),
          label: Text(tr(context, 'Copy')),
        ),
        FilledButton(
          onPressed: () => Navigator.pop(context),
          child: Text(tr(context, 'Close')),
        ),
      ],
    );
  },
);

class _EnrollmentRow extends StatelessWidget {
  const _EnrollmentRow({
    required this.record,
    required this.busy,
    required this.onRevoke,
  });

  final Json record;
  final bool busy;
  final VoidCallback? onRevoke;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final state =
        (record['state'] as String?) ??
        (record['revoked'] == true ? 'revoked' : 'active');
    final tone = switch (state) {
      'active' => PillTone.ok,
      'revoked' => PillTone.danger,
      'expired' => PillTone.warn,
      _ => PillTone.neutral,
    };
    final expires = localTimestamp(context, record['expiresAt']) ?? '—';
    final reusable = record['reusable'] == true;

    return ListTile(
      contentPadding: const EdgeInsets.symmetric(vertical: 4),
      leading: const RecordIcon(Icons.key_outlined),
      title: Wrap(
        spacing: 8,
        runSpacing: 4,
        crossAxisAlignment: WrapCrossAlignment.center,
        children: [
          Text(
            '${record['label'] ?? record['id']}',
            style: Theme.of(context).textTheme.titleSmall,
          ),
          CockpitStatusPill(label: state, tone: tone, dot: true, compact: true),
          if (record['direct'] == true)
            CockpitStatusPill(
              label: tr(context, 'One-time invitation (direct join)'),
              tone: PillTone.info,
              compact: true,
            )
          else if (reusable)
            CockpitStatusPill(
              label: tr(context, 'Reusable'),
              tone: PillTone.info,
              compact: true,
            ),
        ],
      ),
      subtitle: Text(
        '${tr(context, 'Expires')}: $expires · ID ${record['id'] ?? '—'}',
        style: Theme.of(context).textTheme.bodySmall?.copyWith(color: p.muted),
      ),
      trailing: IconButton(
        tooltip: tr(context, 'Revoke enrollment code'),
        icon: Icon(
          Icons.block_rounded,
          color: onRevoke == null ? p.muted.withValues(alpha: .4) : p.danger,
        ),
        onPressed: busy ? null : onRevoke,
      ),
    );
  }
}

class _EnrollmentForm extends StatefulWidget {
  const _EnrollmentForm({required this.allowDirect});

  final bool allowDirect;

  @override
  State<_EnrollmentForm> createState() => _EnrollmentFormState();
}

class _EnrollmentFormState extends State<_EnrollmentForm> {
  final _form = GlobalKey<FormState>();
  final _hoursCtrl = TextEditingController(text: '24');
  String _label = '';
  int _hours = 24;
  bool _reusable = false;
  bool _direct = false;

  static const _presets = [
    (hours: 1, label: '1h'),
    (hours: 24, label: '24h'),
    (hours: 168, label: '7d'),
    (hours: 720, label: '30d'),
  ];

  @override
  void dispose() {
    _hoursCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => AlertDialog(
    title: Text(tr(context, 'Create enrollment code')),
    scrollable: true,
    content: SizedBox(
      width: 440,
      child: Form(
        key: _form,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          spacing: 12,
          children: [
            if (widget.allowDirect) ...[
              DropdownButtonFormField<bool>(
                initialValue: false,
                isExpanded: true,
                decoration: InputDecoration(
                  labelText: tr(context, 'Enrollment type'),
                ),
                items: [
                  DropdownMenuItem(
                    value: false,
                    child: Text(
                      tr(
                        context,
                        'Enrollment request code (approval required)',
                      ),
                      overflow: TextOverflow.ellipsis,
                    ),
                  ),
                  DropdownMenuItem(
                    value: true,
                    child: Text(
                      tr(context, 'One-time invitation (direct join)'),
                      overflow: TextOverflow.ellipsis,
                    ),
                  ),
                ],
                onChanged: (value) => setState(() {
                  _direct = value == true;
                  if (_direct) {
                    _reusable = false;
                    final hours = int.tryParse(_hoursCtrl.text) ?? 24;
                    _hoursCtrl.text = '${hours.clamp(1, 24)}';
                  }
                }),
              ),
              if (_direct)
                Text(
                  tr(
                    context,
                    'The first device to use this invitation joins as a regular member under the current policy.',
                  ),
                ),
            ],
            TextFormField(
              autofocus: true,
              maxLength: 64,
              decoration: InputDecoration(labelText: tr(context, 'Label')),
              validator: (value) => requiredText(context, value),
              onSaved: (value) => _label = value!.trim(),
            ),
            TextFormField(
              controller: _hoursCtrl,
              keyboardType: TextInputType.number,
              decoration: InputDecoration(
                labelText: tr(
                  context,
                  _direct ? 'Hours (1–24)' : 'Hours (1–720)',
                ),
              ),
              validator: (value) {
                final hours = int.tryParse(value?.trim() ?? '');
                return hours == null ||
                        hours < 1 ||
                        hours > (_direct ? 24 : 720)
                    ? tr(
                        context,
                        _direct
                            ? 'Enter a number from 1 through 24.'
                            : 'Enter a number from 1 through 720.',
                      )
                    : null;
              },
              onSaved: (value) => _hours = int.parse(value!.trim()),
            ),
            Wrap(
              spacing: 6,
              runSpacing: 6,
              children: [
                for (final preset in _presets)
                  if (!_direct || preset.hours <= 24)
                    ActionChip(
                      label: Text(preset.label),
                      onPressed: () {
                        setState(() => _hoursCtrl.text = '${preset.hours}');
                      },
                    ),
              ],
            ),
            if (!_direct)
              SwitchListTile(
                contentPadding: EdgeInsets.zero,
                title: Text(tr(context, 'Reusable')),
                subtitle: Text(
                  tr(
                    context,
                    'Allow multiple devices to enroll with this key.',
                  ),
                ),
                value: _reusable,
                onChanged: (value) => setState(() => _reusable = value),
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
      FilledButton(
        onPressed: () {
          if (!_form.currentState!.validate()) return;
          _form.currentState!.save();
          Navigator.pop(context, (
            label: _label,
            hours: _hours,
            reusable: _reusable,
            direct: _direct,
          ));
        },
        child: Text(tr(context, 'Continue')),
      ),
    ],
  );
}
