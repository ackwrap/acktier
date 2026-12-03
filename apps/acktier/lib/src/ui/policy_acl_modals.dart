import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import 'cockpit_widgets.dart';
import 'policy_acl_helpers.dart';
import 'shared.dart';
import 'theme.dart';

Future<Json?> showAclRuleDialog(
  BuildContext context, {
  Json? existing,
  List<String> suggestions = const [],
}) => showDialog<Json>(
  context: context,
  builder: (_) => _AclRuleDialog(existing: existing, suggestions: suggestions),
);

class _AclRuleDialog extends StatefulWidget {
  const _AclRuleDialog({this.existing, this.suggestions = const []});

  final Json? existing;
  final List<String> suggestions;

  @override
  State<_AclRuleDialog> createState() => _AclRuleDialogState();
}

class _AclRuleDialogState extends State<_AclRuleDialog> {
  final _form = GlobalKey<FormState>();
  late String _action = (widget.existing?['action'] as String?) ?? 'accept';
  late String _proto = (widget.existing?['proto'] as String?) ?? '*';
  late final TextEditingController _src;
  late final TextEditingController _dstHost;
  late final TextEditingController _dstPorts;

  static const _protos = ['*', 'tcp', 'udp', 'icmp', 'icmpv6'];

  @override
  void initState() {
    super.initState();
    final srcList = (widget.existing?['src'] as List? ?? const ['*'])
        .map((e) => '$e')
        .toList();
    final dstList = (widget.existing?['dst'] as List? ?? const ['*:*'])
        .map((e) => '$e')
        .toList();
    final parsed = parseDstToken(dstList.isEmpty ? '*:*' : dstList.first);
    _src = TextEditingController(text: srcList.join(', '));
    _dstHost = TextEditingController(
      text: dstList.length > 1
          ? dstList.map((d) => parseDstToken(d).host).join(', ')
          : parsed.host,
    );
    _dstPorts = TextEditingController(text: parsed.ports);
  }

  @override
  void dispose() {
    _src.dispose();
    _dstHost.dispose();
    _dstPorts.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final icmp = isIcmpProto(_proto);
    final p = CockpitPalette.of(context);
    return AlertDialog(
      title: Text(
        tr(context, widget.existing == null ? 'Add ACL rule' : 'Edit ACL rule'),
      ),
      scrollable: true,
      content: SizedBox(
        width: 500,
        child: Form(
          key: _form,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            mainAxisSize: MainAxisSize.min,
            spacing: 14,
            children: [
              SegmentedButton<String>(
                segments: [
                  ButtonSegment(
                    value: 'accept',
                    icon: Icon(Icons.check_circle_outline, color: p.ok, size: 17),
                    label: Text(tr(context, 'Allow')),
                  ),
                  ButtonSegment(
                    value: 'deny',
                    icon: Icon(Icons.block_rounded, color: p.danger, size: 17),
                    label: Text(tr(context, 'Deny')),
                  ),
                ],
                selected: {_action},
                onSelectionChanged: (v) => setState(() => _action = v.single),
              ),
              DropdownButtonFormField<String>(
                initialValue: _protos.contains(_proto) ? _proto : '*',
                decoration: InputDecoration(labelText: tr(context, 'Protocol')),
                items: [
                  for (final proto in _protos)
                    DropdownMenuItem(
                      value: proto,
                      child: Text(proto == '*' ? '* (All)' : proto.toUpperCase()),
                    ),
                ],
                onChanged: (v) {
                  if (v == null) return;
                  setState(() {
                    _proto = v;
                    if (isIcmpProto(v)) _dstPorts.text = '*';
                  });
                },
              ),
              TextFormField(
                controller: _src,
                decoration: InputDecoration(
                  labelText: tr(context, 'Source selectors (comma-separated)'),
                  hintText: '*, group:ops, tag:workstation',
                ),
                validator: (v) => requiredText(context, v),
              ),
              if (widget.suggestions.isNotEmpty)
                Wrap(
                  spacing: 6,
                  runSpacing: 6,
                  children: [
                    for (final s in widget.suggestions.take(6))
                      ActionChip(
                        label: Text(s),
                        onPressed: () {
                          final current = splitCsvTokens(_src.text);
                          if (!current.contains(s)) {
                            _src.text = current.isEmpty ||
                                    (current.length == 1 && current.first == '*')
                                ? s
                                : '${current.join(', ')}, $s';
                          }
                        },
                      ),
                  ],
                ),
              TextFormField(
                controller: _dstHost,
                decoration: InputDecoration(
                  labelText: tr(context, 'Destination targets (comma-separated)'),
                  hintText: '*, tag:gateway, autogroup:internet, 10.77.0.2',
                ),
                validator: (v) => requiredText(context, v),
              ),
              TextFormField(
                controller: _dstPorts,
                enabled: !icmp,
                decoration: InputDecoration(
                  labelText: tr(context, 'Destination ports'),
                  hintText: '*, 22, 80, 443, 8000-8999',
                  helperText: icmp
                      ? tr(context, 'ICMP rules always match wildcard port (*).')
                      : null,
                ),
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
            final srcs = splitCsvTokens(_src.text);
            final hosts = splitCsvTokens(_dstHost.text);
            final dsts = hosts
                .map((h) => formatDstToken(h, _dstPorts.text, _proto))
                .toList(growable: false);
            Navigator.pop(context, <String, dynamic>{
              'action': _action,
              'proto': _proto,
              'src': srcs.isEmpty ? ['*'] : srcs,
              'dst': dsts.isEmpty ? ['*:*'] : dsts,
            });
          },
          child: Text(tr(context, 'Continue')),
        ),
      ],
    );
  }
}

Future<List<Json>?> showQuickRuleWizardDialog(
  BuildContext context, {
  List<String> suggestions = const [],
}) => showDialog<List<Json>>(
  context: context,
  builder: (_) => _QuickRuleWizardDialog(suggestions: suggestions),
);

class _QuickRuleWizardDialog extends StatefulWidget {
  const _QuickRuleWizardDialog({this.suggestions = const []});
  final List<String> suggestions;

  @override
  State<_QuickRuleWizardDialog> createState() => _QuickRuleWizardDialogState();
}

class _QuickRuleWizardDialogState extends State<_QuickRuleWizardDialog> {
  String _scenario = 'isolate';
  final _source = TextEditingController(text: '*');
  final _target = TextEditingController();
  bool _allowInternet = true;

  @override
  void dispose() {
    _source.dispose();
    _target.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    return AlertDialog(
      title: Row(
        spacing: 8,
        children: [
          Icon(Icons.auto_fix_high_rounded, size: 20, color: p.teal),
          Expanded(child: Text(tr(context, 'Quick rule wizard'))),
        ],
      ),
      scrollable: true,
      content: SizedBox(
        width: 500,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          mainAxisSize: MainAxisSize.min,
          spacing: 14,
          children: [
            _ScenarioOption(
              selected: _scenario == 'isolate',
              icon: Icons.shield_outlined,
              title: tr(context, 'One-way isolate node / exit'),
              subtitle: tr(
                context,
                'Allow trusted sources to reach a target node without letting the target access internal peers.',
              ),
              onTap: () => setState(() => _scenario = 'isolate'),
            ),
            _ScenarioOption(
              selected: _scenario == 'internet',
              icon: Icons.public_rounded,
              title: tr(context, 'Allow internet via exit'),
              subtitle: tr(
                context,
                'Grant selected sources outbound access through exit nodes (autogroup:internet:*).',
              ),
              onTap: () => setState(() => _scenario = 'internet'),
            ),
            _ScenarioOption(
              selected: _scenario == 'fullmesh',
              icon: Icons.hub_outlined,
              title: tr(context, 'Allow full mesh'),
              subtitle: tr(
                context,
                'Allow all mesh members to communicate across all ports (* -> *:*).',
              ),
              onTap: () => setState(() => _scenario = 'fullmesh'),
            ),
            if (_scenario != 'fullmesh') ...[
              TextField(
                controller: _source,
                decoration: InputDecoration(
                  labelText: tr(context, 'Source selector'),
                  hintText: '*, group:ops, tag:workstation',
                ),
              ),
              if (_scenario == 'isolate') ...[
                TextField(
                  controller: _target,
                  decoration: InputDecoration(
                    labelText: tr(context, 'Target node or tag'),
                    hintText: 'tag:exit, 10.77.0.5',
                  ),
                ),
                SwitchListTile(
                  contentPadding: EdgeInsets.zero,
                  title: Text(tr(context, 'Allow target outbound internet')),
                  value: _allowInternet,
                  onChanged: (v) => setState(() => _allowInternet = v),
                ),
              ],
              if (widget.suggestions.isNotEmpty)
                Wrap(
                  spacing: 6,
                  runSpacing: 6,
                  children: [
                    for (final s in widget.suggestions.take(6))
                      ActionChip(
                        label: Text(s),
                        onPressed: () {
                          if (_scenario == 'isolate') {
                            _target.text = s;
                          } else {
                            _source.text = s;
                          }
                        },
                      ),
                  ],
                ),
            ],
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: Text(tr(context, 'Cancel')),
        ),
        FilledButton(
          onPressed: () {
            final rules = buildQuickScenarioRules(
              scenario: _scenario,
              source: _source.text,
              target: _target.text,
              allowInternet: _allowInternet,
            );
            Navigator.pop(context, rules);
          },
          child: Text(tr(context, 'Add rules')),
        ),
      ],
    );
  }
}

class _ScenarioOption extends StatelessWidget {
  const _ScenarioOption({
    required this.selected,
    required this.icon,
    required this.title,
    required this.subtitle,
    required this.onTap,
  });

  final bool selected;
  final IconData icon;
  final String title;
  final String subtitle;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    return Material(
      color: selected ? p.okSoft.withValues(alpha: .65) : p.cardSubtle,
      borderRadius: BorderRadius.circular(12),
      child: InkWell(
        onTap: onTap,
        borderRadius: BorderRadius.circular(12),
        child: Container(
          padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(
            borderRadius: BorderRadius.circular(12),
            border: Border.all(
              color: selected ? p.teal : p.border,
              width: selected ? 1.5 : 1,
            ),
          ),
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            spacing: 10,
            children: [
              Icon(icon, size: 20, color: selected ? p.teal : p.muted),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  spacing: 3,
                  children: [
                    Text(title, style: Theme.of(context).textTheme.titleSmall),
                    Text(
                      subtitle,
                      style: Theme.of(context).textTheme.bodySmall,
                    ),
                  ],
                ),
              ),
              if (selected)
                CockpitStatusPill(
                  label: tr(context, 'Selected'),
                  tone: PillTone.ok,
                  compact: true,
                ),
            ],
          ),
        ),
      ),
    );
  }
}

Future<({String name, List<String> members})?> showGroupDialog(
  BuildContext context, {
  String? existingName,
  List<String>? existingMembers,
}) async {
  final form = GlobalKey<FormState>();
  final nameCtrl = TextEditingController(text: existingName ?? 'group:');
  final membersCtrl = TextEditingController(
    text: (existingMembers ?? const []).join(', '),
  );
  final result = await showDialog<({String name, List<String> members})>(
    context: context,
    builder: (context) => AlertDialog(
      title: Text(
        tr(context, existingName == null ? 'Add group' : 'Edit group'),
      ),
      content: SizedBox(
        width: 440,
        child: Form(
          key: form,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            spacing: 12,
            children: [
              TextFormField(
                controller: nameCtrl,
                decoration: InputDecoration(
                  labelText: tr(context, 'Group name'),
                  hintText: 'group:ops',
                ),
                validator: (v) {
                  final missing = requiredText(context, v);
                  if (missing != null) return missing;
                  if (!v!.trim().startsWith('group:')) {
                    return tr(context, 'Group names must start with group:.');
                  }
                  return null;
                },
              ),
              TextFormField(
                controller: membersCtrl,
                maxLines: 3,
                decoration: InputDecoration(
                  labelText: tr(context, 'Members (comma-separated)'),
                  hintText: 'node-a, node-b',
                ),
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
            if (!form.currentState!.validate()) return;
            Navigator.pop(context, (
              name: nameCtrl.text.trim(),
              members: splitCsvTokens(membersCtrl.text),
            ));
          },
          child: Text(tr(context, 'Continue')),
        ),
      ],
    ),
  );
  nameCtrl.dispose();
  membersCtrl.dispose();
  return result;
}

Future<({String alias, String address})?> showHostDialog(
  BuildContext context, {
  String? existingAlias,
  String? existingAddress,
}) async {
  final form = GlobalKey<FormState>();
  final aliasCtrl = TextEditingController(text: existingAlias ?? '');
  final addrCtrl = TextEditingController(text: existingAddress ?? '');
  final result = await showDialog<({String alias, String address})>(
    context: context,
    builder: (context) => AlertDialog(
      title: Text(
        tr(context, existingAlias == null ? 'Add host alias' : 'Edit host alias'),
      ),
      content: SizedBox(
        width: 440,
        child: Form(
          key: form,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            spacing: 12,
            children: [
              TextFormField(
                controller: aliasCtrl,
                decoration: InputDecoration(
                  labelText: tr(context, 'Alias name'),
                  hintText: 'home-lan',
                ),
                validator: (v) => requiredText(context, v),
              ),
              TextFormField(
                controller: addrCtrl,
                decoration: InputDecoration(
                  labelText: tr(context, 'IP or CIDR'),
                  hintText: '192.168.1.0/24',
                ),
                validator: (v) => requiredText(context, v),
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
            if (!form.currentState!.validate()) return;
            Navigator.pop(context, (
              alias: aliasCtrl.text.trim(),
              address: addrCtrl.text.trim(),
            ));
          },
          child: Text(tr(context, 'Continue')),
        ),
      ],
    ),
  );
  aliasCtrl.dispose();
  addrCtrl.dispose();
  return result;
}

Future<Json?> showMemberEditDialog(
  BuildContext context, {
  required Json member,
}) async {
  final form = GlobalKey<FormState>();
  final nameCtrl = TextEditingController(text: '${member['name'] ?? ''}');
  final tagsCtrl = TextEditingController(
    text: (member['tags'] as List? ?? const []).join(', '),
  );
  final routesCtrl = TextEditingController(
    text: (member['routes'] as List? ?? const []).join(', '),
  );

  final result = await showDialog<Json>(
    context: context,
    builder: (context) => AlertDialog(
      title: Text(tr(context, 'Edit member')),
      scrollable: true,
      content: SizedBox(
        width: 460,
        child: Form(
          key: form,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            mainAxisSize: MainAxisSize.min,
            spacing: 12,
            children: [
              TextFormField(
                controller: nameCtrl,
                decoration: InputDecoration(labelText: tr(context, 'Name')),
                validator: (v) => requiredText(context, v),
              ),
              TextFormField(
                controller: tagsCtrl,
                decoration: InputDecoration(
                  labelText: tr(context, 'Tags (comma-separated)'),
                  hintText: 'tag:gateway, tag:exit',
                ),
              ),
              TextFormField(
                controller: routesCtrl,
                maxLines: 2,
                decoration: InputDecoration(
                  labelText: tr(context, 'Advertised routes (CIDR)'),
                  hintText: '192.168.1.0/24, 0.0.0.0/0',
                ),
              ),
              Wrap(
                spacing: 6,
                runSpacing: 6,
                children: [
                  ActionChip(
                    avatar: const Icon(Icons.public_rounded, size: 15),
                    label: const Text('+ 0.0.0.0/0'),
                    onPressed: () {
                      final cur = splitCsvTokens(routesCtrl.text);
                      if (!cur.contains('0.0.0.0/0')) {
                        routesCtrl.text = [...cur, '0.0.0.0/0'].join(', ');
                      }
                    },
                  ),
                  ActionChip(
                    avatar: const Icon(Icons.public_rounded, size: 15),
                    label: const Text('+ ::/0'),
                    onPressed: () {
                      final cur = splitCsvTokens(routesCtrl.text);
                      if (!cur.contains('::/0')) {
                        routesCtrl.text = [...cur, '::/0'].join(', ');
                      }
                    },
                  ),
                ],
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
            if (!form.currentState!.validate()) return;
            final updated = Map<String, dynamic>.from(member)
              ..['name'] = nameCtrl.text.trim()
              ..['tags'] = splitCsvTokens(tagsCtrl.text)
              ..['routes'] = splitCsvTokens(routesCtrl.text);
            Navigator.pop(context, updated);
          },
          child: Text(tr(context, 'Continue')),
        ),
      ],
    ),
  );
  nameCtrl.dispose();
  tagsCtrl.dispose();
  routesCtrl.dispose();
  return result;
}
