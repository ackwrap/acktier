import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import 'cockpit_widgets.dart';
import 'device_labels.dart';
import 'policy_acl_helpers.dart';
import 'shared.dart';
import 'theme.dart';

Future<void> showAccessMatrixDialog(
  BuildContext context, {
  required Json policy,
  bool showExitInfo = true,
  Json? basePolicy,
  String basePolicyLabel = 'Published',
}) => showDialog<void>(
  context: context,
  builder: (_) => _AccessMatrixDialog(
    showExitInfo: showExitInfo,
    policy: policy,
    basePolicy: basePolicy,
    basePolicyLabel: basePolicyLabel,
  ),
);

class _AccessMatrixDialog extends StatefulWidget {
  const _AccessMatrixDialog({
    required this.showExitInfo,
    required this.policy,
    this.basePolicy,
    this.basePolicyLabel = 'Published',
  });

  final bool showExitInfo;
  final Json policy;
  final Json? basePolicy;
  final String basePolicyLabel;

  @override
  State<_AccessMatrixDialog> createState() => _AccessMatrixDialogState();
}

class _AccessMatrixDialogState extends State<_AccessMatrixDialog> {
  String _srcSelector = '';
  String _dstTarget = '';
  String _proto = 'tcp';
  final _port = TextEditingController(text: '443');

  @override
  void initState() {
    super.initState();
    final members = readPolicyMembers(widget.policy);
    if (members.isNotEmpty) {
      _srcSelector = memberSelector(members.first);
    }
  }

  @override
  void dispose() {
    _port.dispose();
    super.dispose();
  }

  static const _quickPorts = [
    ('SSH · 22', 'tcp', '22'),
    ('HTTP · 80', 'tcp', '80'),
    ('HTTPS · 443', 'tcp', '443'),
    ('DNS · 53', 'udp', '53'),
    ('ICMP', 'icmp', ''),
  ];

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final members = readPolicyMembers(widget.policy);
    final hosts = readAclHosts(widget.policy);
    final portDisabled = !usesBusinessPorts(_proto);
    final comparePublished = widget.basePolicy != null;
    final rows = evaluateAccessMatrix(
      widget.policy,
      widget.basePolicy,
      srcSelector: _srcSelector,
      dstTarget: _dstTarget,
      proto: _proto,
      port: portDisabled ? '0' : _port.text,
    ).where((row) => widget.showExitInfo || !isDefaultRoute(row.ip)).toList();

    return AlertDialog(
      title: Text(tr(context, 'Policy connectivity simulator')),
      scrollable: true,
      content: SizedBox(
        width: 680,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          mainAxisSize: MainAxisSize.min,
          spacing: 12,
          children: [
            Wrap(
              spacing: 10,
              runSpacing: 10,
              crossAxisAlignment: WrapCrossAlignment.start,
              children: [
                if (members.isNotEmpty)
                  SizedBox(
                    width: 240,
                    child: CockpitSelectField<String>(
                      value: _srcSelector.isNotEmpty
                          ? _srcSelector
                          : memberSelector(members.first),
                      label: tr(context, 'Source (Src)'),
                      items: [
                        for (final m in members)
                          if (memberSelector(m).isNotEmpty)
                            DropdownMenuItem(
                              value: memberSelector(m),
                              child: Text(
                                '${m['name']} (${m['ipv4'] ?? memberSelector(m)})',
                                overflow: TextOverflow.ellipsis,
                              ),
                            ),
                      ],
                      onChanged: (v) {
                        if (v != null) setState(() => _srcSelector = v);
                      },
                    ),
                  ),
                SizedBox(
                  width: 240,
                  child: CockpitSelectField<String>(
                    value: _dstTarget,
                    label: tr(context, 'Destination target'),
                    items: [
                      DropdownMenuItem(
                        value: '',
                        child: Text(
                          tr(
                            context,
                            widget.showExitInfo
                                ? 'All targets (Matrix)'
                                : 'All members and hosts',
                          ),
                        ),
                      ),
                      if (widget.showExitInfo)
                        DropdownMenuItem(
                          value: 'autogroup:internet',
                          child: Text(tr(context, 'Internet via exit')),
                        ),
                      for (final m in members)
                        if (memberSelector(m).isNotEmpty)
                          DropdownMenuItem(
                            value: memberSelector(m),
                            child: Text(
                              '${m['name']} (${m['ipv4'] ?? memberSelector(m)})',
                              overflow: TextOverflow.ellipsis,
                            ),
                          ),
                      for (final e in hosts.entries)
                        if (widget.showExitInfo || !isDefaultRoute(e.value))
                          DropdownMenuItem(
                            value: 'host:${e.key}',
                            child: Text(
                              '${e.key} (${e.value})',
                              overflow: TextOverflow.ellipsis,
                            ),
                          ),
                    ],
                    onChanged: (v) {
                      if (v != null) setState(() => _dstTarget = v);
                    },
                  ),
                ),
                SizedBox(
                  width: 112,
                  child: CockpitSelectField<String>(
                    value: _proto,
                    label: tr(context, 'Protocol'),
                    items: const [
                      DropdownMenuItem(value: 'tcp', child: Text('TCP')),
                      DropdownMenuItem(value: 'udp', child: Text('UDP')),
                      DropdownMenuItem(value: 'icmp', child: Text('ICMP')),
                    ],
                    onChanged: (v) {
                      if (v != null) setState(() => _proto = v);
                    },
                  ),
                ),
                SizedBox(
                  width: 90,
                  child: CockpitField(
                    controller: _port,
                    enabled: !portDisabled,
                    onChanged: (_) => setState(() {}),
                    label: tr(context, 'Port'),
                    hint: portDisabled ? '*' : '443',
                  ),
                ),
              ],
            ),
            Wrap(
              spacing: 6,
              runSpacing: 6,
              children: [
                for (final qp in _quickPorts)
                  ActionChip(
                    label: Text(qp.$1),
                    onPressed: () => setState(() {
                      _proto = qp.$2;
                      if (qp.$3.isNotEmpty) _port.text = qp.$3;
                    }),
                  ),
              ],
            ),
            if (rows.isEmpty)
              const EmptyState(icon: Icons.rule_rounded)
            else
              Container(
                decoration: BoxDecoration(
                  border: Border.all(color: p.border),
                  borderRadius: BorderRadius.circular(10),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    for (var i = 0; i < rows.length; i++) ...[
                      if (i > 0) const Divider(height: 1),
                      Container(
                        color: rows[i].changed
                            ? p.warn.withValues(alpha: .10)
                            : null,
                        padding: const EdgeInsets.symmetric(
                          horizontal: 12,
                          vertical: 8,
                        ),
                        child: Wrap(
                          alignment: WrapAlignment.spaceBetween,
                          runSpacing: 8,
                          spacing: 10,
                          children: [
                            Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Wrap(
                                  spacing: 6,
                                  children: [
                                    Text(
                                      rows[i].name,
                                      style: Theme.of(context)
                                          .textTheme
                                          .bodyMedium
                                          ?.copyWith(
                                            fontWeight: FontWeight.w700,
                                          ),
                                    ),
                                    if (rows[i].changed)
                                      CockpitStatusPill(
                                        label: tr(context, 'Changed'),
                                        tone: PillTone.warn,
                                        compact: true,
                                      ),
                                  ],
                                ),
                                Text(
                                  rows[i].ip,
                                  style: Theme.of(context).textTheme.bodySmall
                                      ?.copyWith(color: p.muted),
                                ),
                              ],
                            ),
                            Wrap(
                              spacing: 10,
                              runSpacing: 6,
                              children: [
                                if (comparePublished &&
                                    rows[i].published != null)
                                  _DecisionBadge(
                                    prefix: tr(context, widget.basePolicyLabel),
                                    allowed: rows[i].published!.allowed,
                                    ruleIndex: rows[i].published!.ruleIndex,
                                  ),
                                if (rows[i].draft != null)
                                  _DecisionBadge(
                                    prefix: comparePublished
                                        ? tr(context, 'Draft')
                                        : '',
                                    allowed: rows[i].draft!.allowed,
                                    ruleIndex: rows[i].draft!.ruleIndex,
                                  ),
                              ],
                            ),
                          ],
                        ),
                      ),
                    ],
                  ],
                ),
              ),
          ],
        ),
      ),
      actions: [
        FilledButton(
          onPressed: () => Navigator.pop(context),
          child: Text(tr(context, 'Done')),
        ),
      ],
    );
  }
}

class _DecisionBadge extends StatelessWidget {
  const _DecisionBadge({
    required this.prefix,
    required this.allowed,
    required this.ruleIndex,
  });

  final String prefix;
  final bool allowed;
  final int ruleIndex;

  @override
  Widget build(BuildContext context) {
    final label = prefix.isEmpty
        ? tr(context, allowed ? 'Allow' : 'Deny')
        : '$prefix: ${tr(context, allowed ? 'Allow' : 'Deny')}';
    final sub = ruleIndex > 0
        ? '#$ruleIndex'
        : tr(
            context,
            allowed ? 'Default member ICMP allowance' : 'Default deny',
          );
    return Column(
      crossAxisAlignment: CrossAxisAlignment.end,
      children: [
        CockpitStatusPill(
          label: label,
          tone: allowed ? PillTone.ok : PillTone.danger,
          compact: true,
        ),
        Text(sub, style: Theme.of(context).textTheme.labelSmall),
      ],
    );
  }
}
