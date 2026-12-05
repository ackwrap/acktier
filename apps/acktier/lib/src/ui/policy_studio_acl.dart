import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import '../services/managed.dart' show deepCloneJson;
import 'cockpit_widgets.dart';
import 'policy_acl_helpers.dart';
import 'policy_acl_modals.dart';
import 'policy_studio_tabs.dart';
import 'shared.dart';
import 'theme.dart';

const _compactRuleActionsWidth = 164.0;

class StudioAclTab extends StatelessWidget {
  const StudioAclTab({
    super.key,
    required this.rules,
    required this.groups,
    required this.hosts,
    required this.query,
    required this.onQueryChanged,
    required this.mutatePolicy,
    this.members = const [],
    this.policy,
    this.basePolicy,
    this.basePolicyLabel = 'Published',
    this.compactWorkbench = false,
    @Deprecated('Unused; members/groups/hosts are passed directly')
    this.suggestions = const [],
  });

  final List<Json> rules;
  final Map<String, List<String>> groups;
  final Map<String, String> hosts;
  final String query;
  final ValueChanged<String> onQueryChanged;
  final PolicyMutator mutatePolicy;
  final List<Json> members;
  final Json? policy;
  final Json? basePolicy;
  final String basePolicyLabel;
  final bool compactWorkbench;
  final List<String> suggestions;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final effectivePolicy =
        policy ??
        <String, dynamic>{
          'members': members,
          'acl': {'groups': groups, 'hosts': hosts, 'acls': rules},
        };
    final rawOverlay = effectivePolicy['overlay'];
    final overlay = rawOverlay is Json ? rawOverlay : null;
    final internetLabel = tr(context, 'Internet');
    final q = query.trim().toLowerCase();
    final searching = q.isNotEmpty;
    final indexed = <(int, Json)>[
      for (var i = 0; i < rules.length; i++)
        if (!searching ||
            _ruleSearchText(
              i,
              rules[i],
              members: members,
              groups: groups,
              internetLabel: internetLabel,
            ).contains(q))
          (i, rules[i]),
    ];

    final aliases = CockpitResponsiveGrid(
      minItemWidth: 300,
      maxColumns: 2,
      spacing: compactWorkbench ? 0 : 12,
      children: [
        _GroupsCard(
          groups: groups,
          members: members,
          mutatePolicy: mutatePolicy,
          compact: compactWorkbench,
        ),
        _HostsCard(
          hosts: hosts,
          mutatePolicy: mutatePolicy,
          compact: compactWorkbench,
        ),
      ],
    );
    return ListView(
      padding: const EdgeInsets.only(bottom: 16),
      children: [
        Card(
          shape: compactWorkbench
              ? RoundedRectangleBorder(
                  borderRadius: const BorderRadius.vertical(
                    bottom: Radius.circular(14),
                  ),
                  side: BorderSide(color: p.border),
                )
              : null,
          child: Padding(
            padding: const EdgeInsets.all(18),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 12,
              children: [
                CockpitPanelHeader(
                  icon: Icons.rule_rounded,
                  title: 'ACL rules',
                  subtitle: 'Evaluated top-to-bottom. Click edit or use the quick wizard to build common isolation rules.',
                  trailing: Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    children: [
                      if (rules.isNotEmpty || searching || !compactWorkbench)
                        CockpitSearchField(
                          value: query,
                          hint: 'Filter rules',
                          width: compactWorkbench ? 210 : 175,
                          onChanged: onQueryChanged,
                        ),
                      OutlinedButton.icon(
                        onPressed: () => showAccessMatrixDialog(
                          context,
                          policy: effectivePolicy,
                          basePolicy: basePolicy,
                          basePolicyLabel: basePolicyLabel,
                        ),
                        style: compactCockpitButtonStyle(context),
                        icon: const Icon(Icons.radar_rounded, size: 15),
                        label: Text(tr(context, 'Test connectivity')),
                      ),
                      OutlinedButton.icon(
                        onPressed: () async {
                          final plan = await showQuickRuleWizardDialog(
                            context,
                            members: members,
                            groups: groups,
                            hosts: hosts,
                          );
                          if (plan == null ||
                              (plan.prepend.isEmpty && plan.append.isEmpty)) {
                            return;
                          }
                          mutatePolicy((policy) {
                            final acl = ensureAclMap(policy);
                            final list = readAclRules(policy);
                            if (plan.prepend.isNotEmpty) {
                              list.insertAll(0, plan.prepend);
                            }
                            if (plan.append.isNotEmpty) {
                              list.addAll(plan.append);
                            }
                            acl['acls'] = list;
                          });
                        },
                        style: compactCockpitButtonStyle(context),
                        icon: const Icon(Icons.auto_fix_high_rounded, size: 15),
                        label: Text(tr(context, 'Quick rule wizard')),
                      ),
                      CockpitActionButton(
                        label: tr(context, 'Add ACL rule'),
                        icon: Icons.add_rounded,
                        compact: true,
                        onPressed: () async {
                          final created = await showAclRuleDialog(
                            context,
                            members: members,
                            groups: groups,
                            hosts: hosts,
                            overlay: overlay,
                          );
                          if (created == null) return;
                          mutatePolicy((policy) {
                            final acl = ensureAclMap(policy);
                            final list = readAclRules(policy)..add(created);
                            acl['acls'] = list;
                          });
                        },
                      ),
                    ],
                  ),
                ),
                if (searching)
                  Text(
                    tr(
                      context,
                      'Reordering is paused while search filter is active.',
                    ),
                    style: Theme.of(context).textTheme.bodySmall
                        ?.copyWith(color: p.warn),
                  ),
                if (indexed.isEmpty)
                  const EmptyState(icon: Icons.rule_rounded)
                else
                  LayoutBuilder(
                    builder: (context, box) {
                      final scale =
                          MediaQuery.textScalerOf(context).scale(12) / 12;
                      final wide =
                          box.maxWidth >=
                          (compactWorkbench ? 760 : 740) * scale;
                      final table = Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [
                          if (wide) _buildHeaderRow(context, p),
                          for (final (idx, rule) in indexed) ...[
                            const Divider(height: 1),
                            _AclRuleRow(
                              index: idx,
                              rule: rule,
                              members: members,
                              groups: groups,
                              hosts: hosts,
                              policy: effectivePolicy,
                              wide: wide,
                              reorderLocked: searching,
                              onMoveUp: idx > 0 && !searching
                                  ? () => mutatePolicy((policy) {
                                      final acl = ensureAclMap(policy);
                                      final list = readAclRules(policy);
                                      final item = list.removeAt(idx);
                                      list.insert(idx - 1, item);
                                      acl['acls'] = list;
                                    })
                                  : null,
                              onMoveDown: idx < rules.length - 1 && !searching
                                  ? () => mutatePolicy((policy) {
                                      final acl = ensureAclMap(policy);
                                      final list = readAclRules(policy);
                                      final item = list.removeAt(idx);
                                      list.insert(idx + 1, item);
                                      acl['acls'] = list;
                                    })
                                  : null,
                              onEdit: () async {
                                final edited = await showAclRuleDialog(
                                  context,
                                  existing: rule,
                                  editIndex: idx,
                                  members: members,
                                  groups: groups,
                                  hosts: hosts,
                                  overlay: overlay,
                                );
                                if (edited == null) return;
                                mutatePolicy((policy) {
                                  final acl = ensureAclMap(policy);
                                  final list = readAclRules(policy);
                                  list[idx] = edited;
                                  acl['acls'] = list;
                                });
                              },
                              onDuplicate: !compactWorkbench
                                  ? null
                                  : () {
                                      mutatePolicy((policy) {
                                        final acl = ensureAclMap(policy);
                                        final list = readAclRules(policy);
                                        list.insert(
                                          idx + 1,
                                          deepCloneJson(rule),
                                        );
                                        acl['acls'] = list;
                                      });
                                    },
                              onDelete: () => mutatePolicy((policy) {
                                final acl = ensureAclMap(policy);
                                final list = readAclRules(policy)
                                  ..removeAt(idx);
                                acl['acls'] = list;
                              }),
                            ),
                          ],
                        ],
                      );
                      return compactWorkbench
                          ? Container(
                              clipBehavior: Clip.antiAlias,
                              decoration: BoxDecoration(
                                border: Border.all(color: p.border),
                                borderRadius: BorderRadius.circular(9),
                              ),
                              child: table,
                            )
                          : table;
                    },
                  ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        if (compactWorkbench) Card(child: aliases) else aliases,
      ],
    );
  }

  static String _ruleSearchText(
    int idx,
    Json rule, {
    required List<Json> members,
    required Map<String, List<String>> groups,
    required String internetLabel,
  }) {
    final srcs = (rule['src'] as List? ?? const []).map((e) => '$e').toList();
    final dsts = (rule['dst'] as List? ?? const []).map((e) => '$e').toList();
    return [
      '#${idx + 1}',
      '${rule['action'] ?? 'accept'}',
      '${rule['proto'] ?? '*'}',
      ...srcs,
      for (final s in srcs)
        formatAclToken(
          s,
          members: members,
          groups: groups,
          internetLabel: internetLabel,
        ),
      ...dsts,
      for (final d in dsts)
        formatAclToken(
          d,
          members: members,
          groups: groups,
          internetLabel: internetLabel,
        ),
    ].join(' ').toLowerCase();
  }

  Widget _buildHeaderRow(BuildContext context, CockpitPalette p) {
    final s = Theme.of(context).textTheme.labelMedium
        ?.copyWith(color: p.muted, fontWeight: FontWeight.w700);
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 8),
      decoration: BoxDecoration(
        color: p.cardSubtle,
        borderRadius: compactWorkbench ? null : BorderRadius.circular(8),
      ),
      child: Row(
        children: [
          SizedBox(width: 34, child: Text('#', style: s)),
          SizedBox(width: 78, child: Text(tr(context, 'Action'), style: s)),
          SizedBox(width: 60, child: Text(tr(context, 'Protocol'), style: s)),
          Expanded(flex: 2, child: Text(tr(context, 'Source (Src)'), style: s)),
          Expanded(
            flex: 3,
            child: Text(tr(context, 'Destination (Dst)'), style: s),
          ),
          SizedBox(width: 64, child: Text(tr(context, 'Scope'), style: s)),
          if (compactWorkbench)
            SizedBox(
              width: 70,
              child: Text(tr(context, 'Rule hits'), style: s),
            ),
          SizedBox(width: 60, child: Text(tr(context, 'State'), style: s)),
          SizedBox(
            width: compactWorkbench ? _compactRuleActionsWidth : 132,
            child: Text(
              tr(context, 'Actions'),
              textAlign: TextAlign.end,
              style: s,
            ),
          ),
        ],
      ),
    );
  }
}

class _AclRuleRow extends StatelessWidget {
  const _AclRuleRow({
    required this.index,
    required this.rule,
    required this.members,
    required this.groups,
    required this.hosts,
    required this.policy,
    required this.wide,
    required this.reorderLocked,
    required this.onMoveUp,
    required this.onMoveDown,
    required this.onEdit,
    this.onDuplicate,
    required this.onDelete,
  });

  final int index;
  final Json rule;
  final List<Json> members;
  final Map<String, List<String>> groups;
  final Map<String, String> hosts;
  final Json policy;
  final bool wide;
  final bool reorderLocked;
  final VoidCallback? onMoveUp;
  final VoidCallback? onMoveDown;
  final VoidCallback onEdit;
  final VoidCallback? onDuplicate;
  final VoidCallback onDelete;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final rawAction = '${rule['action'] ?? 'accept'}'.trim().toLowerCase();
    final isDeny = rawAction == 'deny' || rawAction == 'drop';
    final proto = '${rule['proto'] ?? '*'}'.toUpperCase();
    final internetLabel = tr(context, 'Internet');
    final src = (rule['src'] as List? ?? const ['*'])
        .map(
          (e) => formatAclToken(
            '$e',
            members: members,
            groups: groups,
            internetLabel: internetLabel,
          ),
        )
        .join(', ');
    final dst = (rule['dst'] as List? ?? const ['*:*'])
        .map(
          (e) => formatAclToken(
            '$e',
            members: members,
            groups: groups,
            internetLabel: internetLabel,
          ),
        )
        .join(', ');
    final reach = computeRuleReach(rule, policy);
    final warnings = validateAclRule(rule, hosts: hosts, groups: groups);

    final ops = Wrap(
      alignment: WrapAlignment.end,
      children: [
        IconButton(
          tooltip: tr(context, 'Edit ACL rule'),
          visualDensity: VisualDensity.compact,
          icon: Icon(Icons.edit_outlined, size: 16, color: p.teal),
          onPressed: onEdit,
        ),
        if (onDuplicate case final duplicate?)
          IconButton(
            tooltip: tr(context, 'Duplicate rule'),
            visualDensity: VisualDensity.compact,
            icon: const Icon(Icons.copy_rounded, size: 15),
            onPressed: duplicate,
          ),
        IconButton(
          tooltip: reorderLocked
              ? tr(context, 'Clear search to reorder')
              : tr(context, 'Move up'),
          visualDensity: VisualDensity.compact,
          icon: const Icon(Icons.arrow_upward_rounded, size: 16),
          onPressed: onMoveUp,
        ),
        IconButton(
          tooltip: reorderLocked
              ? tr(context, 'Clear search to reorder')
              : tr(context, 'Move down'),
          visualDensity: VisualDensity.compact,
          icon: const Icon(Icons.arrow_downward_rounded, size: 16),
          onPressed: onMoveDown,
        ),
        IconButton(
          tooltip: tr(context, 'Delete'),
          visualDensity: VisualDensity.compact,
          icon: Icon(Icons.delete_outline, size: 16, color: p.danger),
          onPressed: onDelete,
        ),
      ],
    );

    if (wide) {
      return Padding(
        padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 8),
        child: Row(
          children: [
            SizedBox(
              width: 34,
              child: Text(
                '#${index + 1}',
                style: Theme.of(context).textTheme.labelMedium?.copyWith(
                  fontFeatures: const [FontFeature.tabularFigures()],
                ),
              ),
            ),
            SizedBox(
              width: 78,
              child: Align(
                alignment: AlignmentDirectional.centerStart,
                child: CockpitStatusPill(
                  label: tr(context, isDeny ? 'Deny' : 'Allow'),
                  tone: isDeny ? PillTone.danger : PillTone.ok,
                  dot: true,
                  compact: true,
                ),
              ),
            ),
            SizedBox(
              width: 60,
              child: Text(
                proto,
                style: const TextStyle(
                  fontFamily: 'monospace',
                  fontSize: 12,
                  fontWeight: FontWeight.w700,
                ),
              ),
            ),
            Expanded(
              flex: 2,
              child: Padding(
                padding: const EdgeInsetsDirectional.only(end: 8),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      src,
                      style: const TextStyle(
                        fontFamily: 'monospace',
                        fontSize: 12.2,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                    if (warnings.isNotEmpty)
                      Text(
                        warnings.first,
                        style: Theme.of(context).textTheme.bodySmall
                            ?.copyWith(color: p.danger),
                      ),
                  ],
                ),
              ),
            ),
            Expanded(
              flex: 3,
              child: Padding(
                padding: const EdgeInsetsDirectional.only(end: 8),
                child: Text(
                  dst,
                  style: const TextStyle(
                    fontFamily: 'monospace',
                    fontSize: 12.2,
                  ),
                ),
              ),
            ),
            SizedBox(
              width: 64,
              child: Text(
                reach,
                style: Theme.of(context).textTheme.bodySmall
                    ?.copyWith(color: p.muted),
              ),
            ),
            if (onDuplicate != null)
              SizedBox(
                width: 70,
                child: Text('—', style: TextStyle(color: p.muted)),
              ),
            SizedBox(
              width: 60,
              child: Align(
                alignment: AlignmentDirectional.centerStart,
                child: CockpitStatusPill(
                  label: tr(context, 'Active'),
                  tone: PillTone.ok,
                  compact: true,
                ),
              ),
            ),
            SizedBox(
              width: onDuplicate == null ? 132 : _compactRuleActionsWidth,
              child: ops,
            ),
          ],
        ),
      );
    }

    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 8),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        spacing: 4,
        children: [
          Row(
            children: [
              Text('#${index + 1}  '),
              CockpitStatusPill(
                label: tr(context, isDeny ? 'Deny' : 'Allow'),
                tone: isDeny ? PillTone.danger : PillTone.ok,
                dot: true,
                compact: true,
              ),
              const SizedBox(width: 6),
              Expanded(
                child: Text(
                  '$proto · $src → $dst',
                  style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
                ),
              ),
            ],
          ),
          Align(alignment: AlignmentDirectional.centerEnd, child: ops),
          if (warnings.isNotEmpty)
            Text(
              warnings.first,
              style: Theme.of(context).textTheme.bodySmall
                  ?.copyWith(color: p.danger),
            ),
        ],
      ),
    );
  }
}

class _GroupsCard extends StatelessWidget {
  const _GroupsCard({
    required this.groups,
    required this.members,
    required this.mutatePolicy,
    this.compact = false,
  });

  final Map<String, List<String>> groups;
  final List<Json> members;
  final PolicyMutator mutatePolicy;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final internetLabel = tr(context, 'Internet');
    final content = Padding(
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        spacing: 10,
        children: [
          CockpitPanelHeader(
            icon: Icons.groups_outlined,
            title: 'Groups',
            trailing: OutlinedButton.icon(
              onPressed: () async {
                final res = await showGroupDialog(
                  context,
                  policyMembers: members,
                );
                if (res == null) return;
                mutatePolicy((policy) {
                  final acl = ensureAclMap(policy);
                  final map = Map<String, dynamic>.from(
                    acl['groups'] as Map? ?? const {},
                  );
                  map[res.name] = res.members;
                  acl['groups'] = map;
                });
              },
              style: compactCockpitButtonStyle(context),
              icon: const Icon(Icons.add_rounded, size: 15),
              label: Text(tr(context, 'Add group')),
            ),
          ),
          if (groups.isEmpty && compact)
            Text('—', style: TextStyle(color: p.muted))
          else if (groups.isEmpty)
            const EmptyState(icon: Icons.groups_outlined)
          else
            for (final entry in groups.entries) ...[
              const Divider(height: 1),
              ListTile(
                dense: true,
                contentPadding: EdgeInsets.zero,
                leading: Icon(Icons.group_outlined, size: 17, color: p.teal),
                title: Text(
                  entry.key,
                  style: const TextStyle(
                    fontFamily: 'monospace',
                    fontWeight: FontWeight.w700,
                  ),
                ),
                subtitle: Text(
                  entry.value.isEmpty
                      ? '—'
                      : entry.value
                            .map(
                              (s) => formatAclToken(
                                s,
                                members: members,
                                groups: groups,
                                internetLabel: internetLabel,
                              ),
                            )
                            .join(', '),
                ),
                trailing: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    TextButton(
                      onPressed: () async {
                        final res = await showGroupDialog(
                          context,
                          existingName: entry.key,
                          existingMembers: entry.value,
                          policyMembers: members,
                        );
                        if (res == null) return;
                        mutatePolicy((policy) {
                          final acl = ensureAclMap(policy);
                          final map = Map<String, dynamic>.from(
                            acl['groups'] as Map? ?? const {},
                          )..remove(entry.key);
                          map[res.name] = res.members;
                          acl['groups'] = map;
                        });
                      },
                      child: Text(tr(context, 'Edit')),
                    ),
                    TextButton(
                      onPressed: () => mutatePolicy((policy) {
                        final acl = ensureAclMap(policy);
                        final map = Map<String, dynamic>.from(
                          acl['groups'] as Map? ?? const {},
                        )..remove(entry.key);
                        acl['groups'] = map;
                      }),
                      style: TextButton.styleFrom(foregroundColor: p.danger),
                      child: Text(tr(context, 'Delete')),
                    ),
                  ],
                ),
              ),
            ],
        ],
      ),
    );
    return compact ? content : Card(child: content);
  }
}

class _HostsCard extends StatelessWidget {
  const _HostsCard({
    required this.hosts,
    required this.mutatePolicy,
    this.compact = false,
  });

  final Map<String, String> hosts;
  final PolicyMutator mutatePolicy;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final content = Padding(
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        spacing: 10,
        children: [
          CockpitPanelHeader(
            icon: Icons.dns_outlined,
            title: 'Host aliases',
            trailing: OutlinedButton.icon(
              onPressed: () async {
                final res = await showHostDialog(context);
                if (res == null) return;
                mutatePolicy((policy) {
                  final acl = ensureAclMap(policy);
                  final map = Map<String, dynamic>.from(
                    acl['hosts'] as Map? ?? const {},
                  );
                  map[res.alias] = res.address;
                  acl['hosts'] = map;
                });
              },
              style: compactCockpitButtonStyle(context),
              icon: const Icon(Icons.add_rounded, size: 15),
              label: Text(tr(context, 'Add host alias')),
            ),
          ),
          if (hosts.isEmpty && compact)
            Text('—', style: TextStyle(color: p.muted))
          else if (hosts.isEmpty)
            const EmptyState(icon: Icons.dns_outlined)
          else
            for (final entry in hosts.entries) ...[
              const Divider(height: 1),
              ListTile(
                dense: true,
                contentPadding: EdgeInsets.zero,
                leading: Icon(
                  Icons.desktop_windows_outlined,
                  size: 17,
                  color: p.indigo,
                ),
                title: Text(
                  entry.key,
                  style: const TextStyle(
                    fontFamily: 'monospace',
                    fontWeight: FontWeight.w700,
                  ),
                ),
                subtitle: Text(
                  entry.value,
                  style: const TextStyle(fontFamily: 'monospace'),
                ),
                trailing: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    TextButton(
                      onPressed: () async {
                        final res = await showHostDialog(
                          context,
                          existingAlias: entry.key,
                          existingAddress: entry.value,
                        );
                        if (res == null) return;
                        mutatePolicy((policy) {
                          final acl = ensureAclMap(policy);
                          final map = Map<String, dynamic>.from(
                            acl['hosts'] as Map? ?? const {},
                          )..remove(entry.key);
                          map[res.alias] = res.address;
                          acl['hosts'] = map;
                        });
                      },
                      child: Text(tr(context, 'Edit')),
                    ),
                    TextButton(
                      onPressed: () => mutatePolicy((policy) {
                        final acl = ensureAclMap(policy);
                        final map = Map<String, dynamic>.from(
                          acl['hosts'] as Map? ?? const {},
                        )..remove(entry.key);
                        acl['hosts'] = map;
                      }),
                      style: TextButton.styleFrom(foregroundColor: p.danger),
                      child: Text(tr(context, 'Delete')),
                    ),
                  ],
                ),
              ),
            ],
        ],
      ),
    );
    return compact ? content : Card(child: content);
  }
}
