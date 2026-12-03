import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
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
    this.joinServerHint,
  });

  final Future<List<Json>> Function() list;
  final Future<Json> Function(String, int, bool) create;
  final Future<void> Function(String) revoke;
  final String? joinServerHint;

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
                    CockpitActionButton(
                      label: tr(context, 'Create enrollment code'),
                      icon: Icons.add_rounded,
                      onPressed: busy
                          ? null
                          : () => run(() async {
                              final fields =
                                  await showDialog<
                                    ({String label, int hours, bool reusable})
                                  >(
                                    context: context,
                                    builder: (_) => const _EnrollmentForm(),
                                  );
                              if (fields == null || !context.mounted) return;
                              final result = await widget.create(
                                fields.label,
                                fields.hours,
                                fields.reusable,
                              );
                              if (!context.mounted) return;
                              final keyValue = result['key'] as String;
                              final serverArg =
                                  widget.joinServerHint ??
                                  '<CENTER_NODE_URL>';
                              await showValue(
                                context,
                                'Enrollment code',
                                keyValue,
                                commandHint:
                                    'acktierd up --server "$serverArg" --auth-key "$keyValue"',
                              );
                            }),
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
                            (
                              value: 'inactive',
                              label: tr(context, 'Inactive'),
                            ),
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
                          onRevoke: _isInactive(key)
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
          if (reusable)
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
  const _EnrollmentForm();

  @override
  State<_EnrollmentForm> createState() => _EnrollmentFormState();
}

class _EnrollmentFormState extends State<_EnrollmentForm> {
  final _form = GlobalKey<FormState>();
  final _hoursCtrl = TextEditingController(text: '24');
  String _label = '';
  int _hours = 24;
  bool _reusable = false;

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
                labelText: tr(context, 'Hours (1–720)'),
              ),
              validator: (value) {
                final hours = int.tryParse(value?.trim() ?? '');
                return hours == null || hours < 1 || hours > 720
                    ? tr(context, 'Enter a number from 1 through 720.')
                    : null;
              },
              onSaved: (value) => _hours = int.parse(value!.trim()),
            ),
            Wrap(
              spacing: 6,
              runSpacing: 6,
              children: [
                for (final preset in _presets)
                  ActionChip(
                    label: Text(preset.label),
                    onPressed: () {
                      setState(() => _hoursCtrl.text = '${preset.hours}');
                    },
                  ),
              ],
            ),
            SwitchListTile(
              contentPadding: EdgeInsets.zero,
              title: Text(tr(context, 'Reusable')),
              subtitle: Text(
                tr(context, 'Allow multiple devices to enroll with this key.'),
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
          ));
        },
        child: Text(tr(context, 'Continue')),
      ),
    ],
  );
}
