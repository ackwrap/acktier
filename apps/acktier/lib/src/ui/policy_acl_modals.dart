import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import 'cockpit_widgets.dart';
import 'device_labels.dart';
import 'policy_acl_helpers.dart';
import 'policy_acl_visibility.dart';
import 'shared.dart';
import 'theme.dart';

export 'policy_acl_matrix_dialog.dart' show showAccessMatrixDialog;
export 'policy_acl_rule_dialog.dart' show showAclRuleDialog;

typedef QuickRulePlan = ({List<Json> prepend, List<Json> append});

Future<QuickRulePlan?> showQuickRuleWizardDialog(
  BuildContext context, {
  bool showExitInfo = true,
  List<Json> members = const [],
  Map<String, List<String>> groups = const {},
  Map<String, String> hosts = const {},
  @Deprecated('Use members/groups/hosts instead')
  List<String> suggestions = const [],
}) => showDialog<QuickRulePlan>(
  context: context,
  builder: (_) => _QuickRuleWizardDialog(
    showExitInfo: showExitInfo,
    members: members,
    groups: groups,
    hosts: hosts,
  ),
);

class _QuickRuleWizardDialog extends StatefulWidget {
  const _QuickRuleWizardDialog({
    required this.showExitInfo,
    required this.members,
    required this.groups,
    required this.hosts,
  });

  final bool showExitInfo;
  final List<Json> members;
  final Map<String, List<String>> groups;
  final Map<String, String> hosts;

  @override
  State<_QuickRuleWizardDialog> createState() => _QuickRuleWizardDialogState();
}

class _QuickRuleWizardDialogState extends State<_QuickRuleWizardDialog> {
  String _scenario = 'oneway';
  String _source = '*';
  late String _target;
  bool _allowAccess = true;
  bool _allowInternet = true;

  @override
  void initState() {
    super.initState();
    final exitLike = widget.showExitInfo
        ? widget.members
              .where(
                (m) => (m['routes'] as List? ?? const []).any(isDefaultRoute),
              )
              .firstOrNull
        : null;
    final firstMember = exitLike ?? widget.members.firstOrNull;
    _target = memberSelector(firstMember).isNotEmpty
        ? memberSelector(firstMember)
        : (_allTags.firstOrNull ?? _allGroups.firstOrNull ?? '');
  }

  List<String> get _allTags {
    final set = <String>{};
    for (final m in widget.members) {
      for (final raw in (m['tags'] as List? ?? const [])) {
        final t = '$raw'.trim();
        if (t.isNotEmpty) set.add(t.startsWith('tag:') ? t : 'tag:$t');
      }
    }
    return set.toList()..sort();
  }

  List<String> get _allGroups => widget.groups.keys.toList()..sort();

  List<({String value, String label})> get _targetOptions {
    final out = <({String value, String label})>[];
    for (final m in widget.members) {
      final sel = memberSelector(m);
      if (sel.isEmpty) continue;
      final ip = '${m['ipv4'] ?? ''}'.trim();
      out.add((
        value: sel,
        label: ip.isNotEmpty
            ? '${m['name']} ($sel · $ip)'
            : '${m['name']} ($sel)',
      ));
    }
    for (final tg in _allTags) {
      out.add((value: tg, label: tg));
    }
    for (final g in _allGroups) {
      out.add((value: g, label: g));
    }
    return out;
  }

  List<({String value, String label})> _sourceOptions(BuildContext context) {
    final out = <({String value, String label})>[
      (value: '*', label: '* (${tr(context, 'Any')})'),
    ];
    for (final g in _allGroups) {
      out.add((value: g, label: g));
    }
    for (final tg in _allTags) {
      out.add((value: tg, label: tg));
    }
    for (final m in widget.members) {
      final sel = memberSelector(m);
      if (sel.isEmpty) continue;
      out.add((value: sel, label: '${m['name']} ($sel)'));
    }
    return out;
  }

  String _formatToken(String token, BuildContext context) => formatAclToken(
    token,
    members: widget.members,
    groups: widget.groups,
    internetLabel: tr(context, 'Internet'),
  );

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final targets = _targetOptions;
    final sources = _sourceOptions(context);
    final effectiveTarget = targets.any((t) => t.value == _target)
        ? _target
        : (targets.firstOrNull?.value ?? '');
    final effectiveSource = sources.any((s) => s.value == _source)
        ? _source
        : '*';

    final plan = buildPresetRulePlan(
      scenario: _scenario,
      source: effectiveSource,
      target: effectiveTarget,
      allowAccess: _allowAccess,
      allowInternet: widget.showExitInfo && _allowInternet,
    );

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
        width: 540,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          mainAxisSize: MainAxisSize.min,
          spacing: 12,
          children: [
            _ScenarioOption(
              selected: _scenario == 'oneway',
              icon: Icons.shield_outlined,
              title: tr(
                context,
                widget.showExitInfo
                    ? 'One-way isolate node / exit'
                    : 'One-way isolate node',
              ),
              subtitle: tr(
                context,
                'Allow trusted sources to reach a target node without letting the target access internal peers.',
              ),
              onTap: () => setState(() => _scenario = 'oneway'),
            ),
            if (widget.showExitInfo)
              _ScenarioOption(
                selected: _scenario == 'exit',
                icon: Icons.public_rounded,
                title: tr(context, 'Allow internet via exit'),
                subtitle: tr(
                  context,
                  'Grant selected sources outbound access through exit nodes (autogroup:internet:*).',
                ),
                onTap: () => setState(() => _scenario = 'exit'),
              ),
            _ScenarioOption(
              selected: _scenario == 'mesh',
              icon: Icons.hub_outlined,
              title: tr(context, 'Allow full mesh'),
              subtitle: tr(
                context,
                widget.showExitInfo
                    ? 'Allow all ports between overlay addresses. Subnet and exit routes need separate rules.'
                    : 'Allow all ports between overlay addresses. Subnet routes need separate rules.',
              ),
              onTap: () => setState(() => _scenario = 'mesh'),
            ),
            if (_scenario == 'oneway' && targets.isNotEmpty)
              CockpitSelectField<String>(
                value: effectiveTarget,
                label: tr(
                  context,
                  widget.showExitInfo
                      ? 'Isolated node / exit'
                      : 'Isolated node',
                ),
                items: [
                  for (final t in targets)
                    DropdownMenuItem(
                      value: t.value,
                      child: Text(t.label, overflow: TextOverflow.ellipsis),
                    ),
                ],
                onChanged: (v) {
                  if (v != null) setState(() => _target = v);
                },
              ),
            if (_scenario != 'mesh')
              CockpitSelectField<String>(
                value: effectiveSource,
                label: tr(context, 'Allowed callers'),
                items: [
                  for (final s in sources)
                    DropdownMenuItem(
                      value: s.value,
                      child: Text(s.label, overflow: TextOverflow.ellipsis),
                    ),
                ],
                onChanged: (v) {
                  if (v != null) setState(() => _source = v);
                },
              ),
            if (_scenario == 'oneway') ...[
              CheckboxListTile(
                contentPadding: EdgeInsets.zero,
                title: Text(tr(context, 'Allow callers to access this node')),
                value: _allowAccess,
                onChanged: (v) => setState(() => _allowAccess = v ?? true),
              ),
              if (widget.showExitInfo)
                CheckboxListTile(
                  contentPadding: EdgeInsets.zero,
                  title: Text(
                    tr(context, 'Allow callers to reach the internet via exit'),
                  ),
                  value: _allowInternet,
                  onChanged: (v) => setState(() => _allowInternet = v ?? true),
                ),
            ],
            Container(
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: p.cardSubtle,
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: p.border),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                spacing: 6,
                children: [
                  Text(
                    tr(context, 'Rules to be added'),
                    style: Theme.of(context).textTheme.labelMedium,
                  ),
                  for (final r in plan.prepend)
                    Wrap(
                      spacing: 6,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: [
                        CockpitStatusPill(
                          label: tr(context, 'Top'),
                          tone: PillTone.danger,
                          compact: true,
                        ),
                        CockpitStatusPill(
                          label: tr(context, 'Deny'),
                          tone: PillTone.danger,
                          compact: true,
                        ),
                        Text(
                          '${_formatToken('${(r['src'] as List).first}', context)} → *:*',
                          style: Theme.of(context).textTheme.bodySmall,
                        ),
                      ],
                    ),
                  for (final r in plan.append)
                    Wrap(
                      spacing: 6,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: [
                        CockpitStatusPill(
                          label: tr(context, 'Allow'),
                          tone: PillTone.ok,
                          compact: true,
                        ),
                        Text(
                          '${_formatToken('${(r['src'] as List).first}', context)} → ${(r['dst'] as List).map((d) => _formatToken('$d', context)).join(', ')}',
                          style: Theme.of(context).textTheme.bodySmall,
                        ),
                      ],
                    ),
                ],
              ),
            ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: Text(tr(context, 'Cancel')),
        ),
        FilledButton(
          onPressed: plan.prepend.isEmpty && plan.append.isEmpty
              ? null
              : () => Navigator.pop(context, plan),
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
  bool showExitInfo = true,
  String? existingName,
  List<String>? existingMembers,
  List<Json> policyMembers = const [],
}) => showDialog<({String name, List<String> members})>(
  context: context,
  builder: (_) => _GroupDialog(
    showExitInfo: showExitInfo,
    existingName: existingName,
    existingMembers: existingMembers,
    policyMembers: policyMembers,
  ),
);

class _GroupDialog extends StatefulWidget {
  const _GroupDialog({
    required this.showExitInfo,
    this.existingName,
    this.existingMembers,
    required this.policyMembers,
  });

  final bool showExitInfo;
  final String? existingName;
  final List<String>? existingMembers;
  final List<Json> policyMembers;

  @override
  State<_GroupDialog> createState() => _GroupDialogState();
}

class _GroupDialogState extends State<_GroupDialog> {
  final _form = GlobalKey<FormState>();
  late final TextEditingController _nameCtrl;
  late final TextEditingController _extraCtrl;
  late final Set<String> _selectedNodes;
  late final Map<String, List<String>> _originalByCanonical;

  @override
  void initState() {
    super.initState();
    _nameCtrl = TextEditingController(text: widget.existingName ?? 'group:');
    final split = splitGroupMembers(
      widget.existingMembers ?? const [],
      widget.policyMembers,
    );
    _selectedNodes = split.selectedNodes.toSet();
    _extraCtrl = TextEditingController(text: split.extra.join(', '));
    _originalByCanonical = split.originalByCanonical;
  }

  @override
  void dispose() {
    _nameCtrl.dispose();
    _extraCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: Text(
        tr(context, widget.existingName == null ? 'Add group' : 'Edit group'),
      ),
      scrollable: true,
      content: SizedBox(
        width: 460,
        child: Form(
          key: _form,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            mainAxisSize: MainAxisSize.min,
            spacing: 12,
            children: [
              CockpitField(
                controller: _nameCtrl,
                label: tr(context, 'Group name'),
                hint: 'group:ops',
                validator: (v) {
                  final missing = requiredText(context, v);
                  if (missing != null) return missing;
                  if (!v!.trim().startsWith('group:')) {
                    return tr(context, 'Group names must start with group:.');
                  }
                  return null;
                },
              ),
              if (widget.policyMembers.isNotEmpty)
                ConstrainedBox(
                  constraints: const BoxConstraints(maxHeight: 180),
                  child: SingleChildScrollView(
                    child: Column(
                      children: [
                        for (final m in widget.policyMembers)
                          if (memberSelector(m).isNotEmpty)
                            CheckboxListTile(
                              dense: true,
                              contentPadding: EdgeInsets.zero,
                              title: Text(
                                '${m['name']} (${memberSelector(m)})',
                              ),
                              value: _selectedNodes.any(
                                (s) => memberMatchesSelector(m, s),
                              ),
                              onChanged: (checked) {
                                setState(() {
                                  _selectedNodes.removeWhere(
                                    (s) => memberMatchesSelector(m, s),
                                  );
                                  if (checked == true) {
                                    _selectedNodes.add(memberSelector(m));
                                  }
                                });
                              },
                            ),
                      ],
                    ),
                  ),
                ),
              CockpitField(
                controller: _extraCtrl,
                maxLines: 2,
                label: tr(context, 'Tags / CIDR (comma-separated)'),
                hint: 'tag:admin, 10.77.0.5',
                validator: (v) =>
                    !widget.showExitInfo &&
                        splitCsvTokens(v ?? '').any(isExitSelector)
                    ? tr(context, 'Use a member or subnet.')
                    : null,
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
            final combined = mergeGroupMembers(
              _selectedNodes,
              splitCsvTokens(_extraCtrl.text),
              _originalByCanonical,
            );
            Navigator.pop(context, (
              name: _nameCtrl.text.trim(),
              members: combined,
            ));
          },
          child: Text(tr(context, 'Continue')),
        ),
      ],
    );
  }
}

Future<({String alias, String address})?> showHostDialog(
  BuildContext context, {
  PolicyAclView? view,
  String? existingAlias,
  String? existingAddress,
}) async {
  final form = GlobalKey<FormState>();
  late String alias;
  late String address;
  return showDialog<({String alias, String address})>(
    context: context,
    builder: (context) => AlertDialog(
      title: Text(
        tr(
          context,
          existingAlias == null ? 'Add host alias' : 'Edit host alias',
        ),
      ),
      content: SizedBox(
        width: 440,
        child: Form(
          key: form,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            spacing: 12,
            children: [
              CockpitField(
                initialValue: existingAlias,
                onSaved: (v) => alias = v!.trim(),
                label: tr(context, 'Alias name'),
                hint: 'home-lan',
                validator: (v) => view?.hiddenAlias(v?.trim() ?? '') == true
                    ? tr(context, 'Choose another alias.')
                    : requiredText(context, v),
              ),
              CockpitField(
                initialValue: existingAddress,
                onSaved: (v) => address = v!.trim(),
                label: tr(context, 'IP or CIDR'),
                hint: '192.168.1.0/24',
                validator: (v) =>
                    view?.showExitInfo == false && isExitSelector(v ?? '')
                    ? tr(context, 'Use a member or subnet.')
                    : requiredText(context, v),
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
            form.currentState!.save();
            Navigator.pop(context, (alias: alias, address: address));
          },
          child: Text(tr(context, 'Continue')),
        ),
      ],
    ),
  );
}

Future<Json?> showMemberEditDialog(
  BuildContext context, {
  required Json member,
  bool showExitInfo = true,
}) => showDialog<Json>(
  context: context,
  builder: (_) => _MemberEditDialog(member: member, showExitInfo: showExitInfo),
);

class _MemberEditDialog extends StatefulWidget {
  const _MemberEditDialog({required this.member, required this.showExitInfo});

  final Json member;
  final bool showExitInfo;

  @override
  State<_MemberEditDialog> createState() => _MemberEditDialogState();
}

class _MemberEditDialogState extends State<_MemberEditDialog> {
  final form = GlobalKey<FormState>();
  Json get member => widget.member;
  bool get showExitInfo => widget.showExitInfo;
  late final nameCtrl = TextEditingController(text: '${member['name'] ?? ''}');
  late final tagsCtrl = TextEditingController(
    text: (member['tags'] as List? ?? const []).join(', '),
  );
  late final routes = member['routes'] as List? ?? const [];
  late final routesCtrl = TextEditingController(
    text: routes.where((r) => showExitInfo || !isDefaultRoute(r)).join(', '),
  );

  @override
  void dispose() {
    nameCtrl.dispose();
    tagsCtrl.dispose();
    routesCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => AlertDialog(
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
            CockpitField(
              controller: nameCtrl,
              label: tr(context, 'Name'),
              validator: (v) => requiredText(context, v),
            ),
            CockpitField(
              controller: tagsCtrl,
              label: tr(context, 'Tags (comma-separated)'),
              hint: showExitInfo ? 'tag:gateway, tag:exit' : 'tag:gateway',
            ),
            CockpitField(
              controller: routesCtrl,
              maxLines: 2,
              label: tr(context, 'Advertised routes (CIDR)'),
              hint: showExitInfo
                  ? '192.168.1.0/24, 0.0.0.0/0'
                  : '192.168.1.0/24',
              validator: (v) =>
                  !showExitInfo && splitCsvTokens(v ?? '').any(isDefaultRoute)
                  ? tr(context, 'Use a member or subnet.')
                  : null,
            ),
            if (showExitInfo)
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
          final updatedRoutes = splitCsvTokens(routesCtrl.text).toList();
          if (!showExitInfo) {
            for (final (index, route) in routes.indexed) {
              if (isDefaultRoute(route)) {
                updatedRoutes.insert(
                  index.clamp(0, updatedRoutes.length),
                  route as String,
                );
              }
            }
          }
          final updated = Map<String, dynamic>.from(member)
            ..['name'] = nameCtrl.text.trim()
            ..['tags'] = splitCsvTokens(tagsCtrl.text)
            ..['routes'] = updatedRoutes;
          Navigator.pop(context, updated);
        },
        child: Text(tr(context, 'Continue')),
      ),
    ],
  );
}
