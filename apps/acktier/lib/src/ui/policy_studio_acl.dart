import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import 'cockpit_widgets.dart';
import 'policy_acl_helpers.dart';
import 'policy_acl_modals.dart';
import 'policy_studio_tabs.dart';
import 'shared.dart';
import 'theme.dart';

class StudioAclTab extends StatelessWidget {
  const StudioAclTab({
    super.key,
    required this.rules,
    required this.groups,
    required this.hosts,
    required this.query,
    required this.onQueryChanged,
    required this.suggestions,
    required this.mutatePolicy,
  });

  final List<Json> rules;
  final Map<String, List<String>> groups;
  final Map<String, String> hosts;
  final String query;
  final ValueChanged<String> onQueryChanged;
  final List<String> suggestions;
  final PolicyMutator mutatePolicy;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final q = query.trim().toLowerCase();
    final searching = q.isNotEmpty;
    final indexed = <(int, Json)>[
      for (var i = 0; i < rules.length; i++)
        if (!searching ||
            '${rules[i]['action']} ${rules[i]['proto']} ${rules[i]['src']} ${rules[i]['dst']}'
                .toLowerCase()
                .contains(q))
          (i, rules[i]),
    ];

    return ListView(
      padding: const EdgeInsets.only(bottom: 16),
      children: [
        Card(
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
                      CockpitSearchField(
                        value: query,
                        hint: 'Filter rules',
                        width: 175,
                        onChanged: onQueryChanged,
                      ),
                      OutlinedButton.icon(
                        onPressed: () async {
                          final added = await showQuickRuleWizardDialog(
                            context,
                            suggestions: suggestions,
                          );
                          if (added == null || added.isEmpty) return;
                          mutatePolicy((policy) {
                            final acl = ensureAclMap(policy);
                            final list = readAclRules(policy)..addAll(added);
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
                            suggestions: suggestions,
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
                      final wide = box.maxWidth >= 620;
                      return Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [
                          if (wide) _buildHeaderRow(context, p),
                          for (final (idx, rule) in indexed) ...[
                            const Divider(height: 1),
                            _AclRuleRow(
                              index: idx,
                              rule: rule,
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
                                  suggestions: suggestions,
                                );
                                if (edited == null) return;
                                mutatePolicy((policy) {
                                  final acl = ensureAclMap(policy);
                                  final list = readAclRules(policy);
                                  list[idx] = edited;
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
                    },
                  ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        CockpitResponsiveGrid(
          minItemWidth: 300,
          maxColumns: 2,
          children: [
            _GroupsCard(groups: groups, mutatePolicy: mutatePolicy),
            _HostsCard(hosts: hosts, mutatePolicy: mutatePolicy),
          ],
        ),
      ],
    );
  }

  Widget _buildHeaderRow(BuildContext context, CockpitPalette p) {
    final s = Theme.of(context).textTheme.labelMedium
        ?.copyWith(color: p.muted, fontWeight: FontWeight.w700);
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 8),
      decoration: BoxDecoration(
        color: p.cardSubtle,
        borderRadius: BorderRadius.circular(8),
      ),
      child: Row(
        children: [
          SizedBox(width: 34, child: Text('#', style: s)),
          SizedBox(width: 78, child: Text(tr(context, 'Action'), style: s)),
          SizedBox(width: 64, child: Text(tr(context, 'Protocol'), style: s)),
          Expanded(flex: 2, child: Text(tr(context, 'Source (Src)'), style: s)),
          Expanded(
            flex: 3,
            child: Text(tr(context, 'Destination (Dst)'), style: s),
          ),
          SizedBox(width: 64, child: Text(tr(context, 'State'), style: s)),
          SizedBox(
            width: 132,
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
    required this.wide,
    required this.reorderLocked,
    required this.onMoveUp,
    required this.onMoveDown,
    required this.onEdit,
    required this.onDelete,
  });

  final int index;
  final Json rule;
  final bool wide;
  final bool reorderLocked;
  final VoidCallback? onMoveUp;
  final VoidCallback? onMoveDown;
  final VoidCallback onEdit;
  final VoidCallback onDelete;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final isDeny = rule['action'] == 'deny' || rule['action'] == 'drop';
    final proto = '${rule['proto'] ?? '*'}'.toUpperCase();
    final src = (rule['src'] as List? ?? const ['*']).join(', ');
    final dst = (rule['dst'] as List? ?? const ['*:*']).join(', ');

    final ops = Row(
      mainAxisSize: MainAxisSize.min,
      mainAxisAlignment: MainAxisAlignment.end,
      children: [
        IconButton(
          tooltip: tr(context, 'Edit ACL rule'),
          visualDensity: VisualDensity.compact,
          icon: Icon(Icons.edit_outlined, size: 16, color: p.teal),
          onPressed: onEdit,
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
              width: 64,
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
                child: Text(
                  src,
                  style: const TextStyle(
                    fontFamily: 'monospace',
                    fontSize: 12.2,
                    fontWeight: FontWeight.w600,
                  ),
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
              child: Align(
                alignment: AlignmentDirectional.centerStart,
                child: CockpitStatusPill(
                  label: tr(context, 'Active'),
                  tone: PillTone.ok,
                  compact: true,
                ),
              ),
            ),
            SizedBox(width: 132, child: ops),
          ],
        ),
      );
    }

    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 8),
      child: Row(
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
          ops,
        ],
      ),
    );
  }
}

class _GroupsCard extends StatelessWidget {
  const _GroupsCard({required this.groups, required this.mutatePolicy});

  final Map<String, List<String>> groups;
  final PolicyMutator mutatePolicy;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    return Card(
      child: Padding(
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
                  final res = await showGroupDialog(context);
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
            if (groups.isEmpty)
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
                    entry.value.isEmpty ? '—' : entry.value.join(', '),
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
      ),
    );
  }
}

class _HostsCard extends StatelessWidget {
  const _HostsCard({required this.hosts, required this.mutatePolicy});

  final Map<String, String> hosts;
  final PolicyMutator mutatePolicy;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    return Card(
      child: Padding(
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
            if (hosts.isEmpty)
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
      ),
    );
  }
}
