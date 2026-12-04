import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import 'cockpit_widgets.dart';
import 'managed_policy.dart';
import 'policy_acl_helpers.dart';
import 'policy_acl_modals.dart';
import 'policy_exit_setup.dart';
import 'shared.dart';
import 'theme.dart';

typedef PolicyMutator = void Function(void Function(Json policy) fn);

class StudioMembersTab extends StatelessWidget {
  const StudioMembersTab({
    super.key,
    required this.readDraft,
    required this.mutatePolicy,
    this.deviceRecords,
    this.confirmRevocation = false,
  });

  final Json Function() readDraft;
  final PolicyMutator mutatePolicy;
  final Widget? deviceRecords;
  final bool confirmRevocation;

  Future<void> _setUpExit(BuildContext context, Json member) async {
    final draft = readDraft();
    final selected = await showIPv4ExitSetup(
      context,
      gateway: member,
      members: readPolicyMembers(draft),
    );
    if (!context.mounted || selected == null) return;
    final next = identical(readDraft(), draft)
        ? policyWithIPv4Exit(draft, member['nodeKey'] as String, selected)
        : null;
    if (next == null) {
      showNotice(
        context,
        'Check the selected devices and any conflicting host aliases in the draft.',
      );
    } else if (!identical(next, draft)) {
      mutatePolicy((policy) => policy.addAll(next));
      showNotice(
        context,
        'IPv4 exit added to draft. Review and publish it to apply.',
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final members = readPolicyMembers(readDraft());
    return AppPage(
      children: [
        ?deviceRecords,
        Card(
          child: Padding(
            padding: const EdgeInsets.all(18),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 10,
              children: [
                const CockpitPanelHeader(
                  icon: Icons.devices_outlined,
                  title: 'Members & routes',
                  subtitle: 'Edit member tags and advertised subnet or exit routes in this draft.',
                ),
                if (members.isEmpty)
                  const EmptyState(icon: Icons.devices_outlined)
                else
                  for (var i = 0; i < members.length; i++) ...[
                    const Divider(height: 1),
                    _MemberRow(
                      member: members[i],
                      dangerColor: p.danger,
                      onSetUpExit:
                          members.length > 1 &&
                              members[i]['nodeKey'] is String &&
                              (members[i]['ipv4'] as String? ?? '').isNotEmpty
                          ? () => _setUpExit(context, members[i])
                          : null,
                      onEdit: () async {
                        final updated = await showMemberEditDialog(
                          context,
                          member: members[i],
                        );
                        if (updated == null) return;
                        mutatePolicy((policy) {
                          final list = readPolicyMembers(policy);
                          list[i] = updated;
                          policy['members'] = list;
                        });
                      },
                      removeLabel: confirmRevocation
                          ? 'Revoke device access'
                          : 'Delete',
                      onRemove: () async {
                        final member = members[i];
                        if (confirmRevocation &&
                            !await confirm(
                              context,
                              'Revoke device access',
                              detail: [
                                '${member['name'] ?? member['nodeKey']} · ${member['ipv4'] ?? member['ipv6'] ?? '—'}',
                                tr(
                                  context,
                                  'This device loses access when you publish the policy.',
                                ),
                              ].join('\n\n'),
                            )) {
                          return;
                        }
                        if (!context.mounted) return;
                        mutatePolicy((policy) {
                          final list = readPolicyMembers(policy);
                          if (confirmRevocation) {
                            list.removeWhere(
                              (row) => row['nodeKey'] == member['nodeKey'],
                            );
                          } else {
                            list.removeAt(i);
                          }
                          policy['members'] = list;
                        });
                      },
                    ),
                  ],
              ],
            ),
          ),
        ),
      ],
    );
  }
}

class StudioDnsStunTab extends StatelessWidget {
  const StudioDnsStunTab({
    super.key,
    required this.magicDns,
    required this.autoIPv6,
    required this.dnsDomain,
    required this.dnsServers,
    required this.stunPrimary,
    required this.stunSecondary,
    required this.mutatePolicy,
    this.signedSource = false,
  });

  final bool magicDns;
  final bool autoIPv6;
  final TextEditingController dnsDomain;
  final TextEditingController dnsServers;
  final TextEditingController stunPrimary;
  final TextEditingController stunSecondary;
  final PolicyMutator mutatePolicy;
  final bool signedSource;

  void _setStunAddress(
    Json policy,
    String key,
    String sourceKey,
    String value,
  ) {
    if (signedSource) {
      policy[sourceKey] = value;
      return;
    }
    final stun = Map<String, dynamic>.from(policy['stun'] as Map? ?? const {});
    stun[key] = value;
    policy['stun'] = stun;
  }

  @override
  Widget build(BuildContext context) => AppPage(
    children: [
      CockpitResponsiveGrid(
        minItemWidth: 340,
        maxColumns: 2,
        children: [
          Card(
            child: Padding(
              padding: const EdgeInsets.all(18),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                spacing: 12,
                children: [
                  const CockpitPanelHeader(
                    icon: Icons.dns_rounded,
                    title: 'DNS',
                    subtitle: 'Configure MagicDNS and upstream nameservers.',
                  ),
                  SwitchListTile(
                    contentPadding: EdgeInsets.zero,
                    title: const Text('MagicDNS'),
                    subtitle: Text(
                      tr(
                        context,
                        'Resolve mesh member hostnames automatically.',
                      ),
                    ),
                    value: magicDns,
                    onChanged: (v) => mutatePolicy((policy) {
                      ensureDnsMap(
                        policy,
                      )[signedSource ? 'enableMagicDNS' : 'magicDNS'] = v;
                    }),
                  ),
                  TextField(
                    controller: dnsDomain,
                    decoration: InputDecoration(
                      labelText: tr(context, 'Base domain suffix'),
                      hintText: 'acktier.internal',
                    ),
                    onChanged: (v) => mutatePolicy((policy) {
                      ensureDnsMap(policy)[signedSource
                          ? 'magicDNSSuffix'
                          : 'baseDomain'] = v
                          .trim();
                    }),
                  ),
                  TextField(
                    controller: dnsServers,
                    decoration: InputDecoration(
                      labelText: tr(
                        context,
                        'Upstream nameservers (comma-separated)',
                      ),
                      hintText: '1.1.1.1, 8.8.8.8',
                    ),
                    onChanged: (v) => mutatePolicy((policy) {
                      ensureDnsMap(policy)['nameservers'] = splitCsvTokens(v);
                    }),
                  ),
                ],
              ),
            ),
          ),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(18),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                spacing: 12,
                children: [
                  const CockpitPanelHeader(
                    icon: Icons.radar_rounded,
                    title: 'STUN',
                    subtitle:
                        'Optional custom primary and secondary STUN endpoints.',
                  ),
                  TextField(
                    controller: stunPrimary,
                    decoration: InputDecoration(
                      labelText: tr(context, 'Primary STUN'),
                      hintText: signedSource
                          ? '203.0.113.1:3478'
                          : 'stun.example.com:3478',
                    ),
                    onChanged: (v) => mutatePolicy((policy) {
                      _setStunAddress(policy, 'primary', 'stunAddr', v.trim());
                    }),
                  ),
                  TextField(
                    controller: stunSecondary,
                    decoration: InputDecoration(
                      labelText: tr(context, 'Secondary STUN'),
                      hintText: signedSource
                          ? '203.0.113.2:3478'
                          : 'stun2.example.com:3479',
                    ),
                    onChanged: (v) => mutatePolicy((policy) {
                      _setStunAddress(
                        policy,
                        'secondary',
                        'stunAltAddr',
                        v.trim(),
                      );
                    }),
                  ),
                  const Divider(),
                  SwitchListTile(
                    contentPadding: EdgeInsets.zero,
                    title: Text(
                      tr(context, 'Automatically assign IPv6 to new devices'),
                    ),
                    subtitle: Text(
                      tr(
                        context,
                        'Only devices that report IPv6 support receive an address. Existing addresses stay the same.',
                      ),
                    ),
                    value: autoIPv6,
                    onChanged: (enabled) => mutatePolicy((policy) {
                      if (enabled) {
                        policy['autoIPv6'] = true;
                      } else {
                        policy.remove('autoIPv6');
                      }
                    }),
                  ),
                ],
              ),
            ),
          ),
        ],
      ),
    ],
  );
}

class StudioPreviewTab extends StatelessWidget {
  const StudioPreviewTab({
    super.key,
    required this.dirty,
    required this.busy,
    required this.error,
    required this.src,
    required this.dst,
    required this.port,
    required this.proto,
    required this.result,
    required this.onProtoChanged,
    required this.onQuickChip,
    required this.onRun,
  });

  final bool dirty;
  final bool busy;
  final Object? error;
  final TextEditingController src;
  final TextEditingController dst;
  final TextEditingController port;
  final String proto;
  final Json? result;
  final ValueChanged<String> onProtoChanged;
  final void Function(String proto, String port) onQuickChip;
  final VoidCallback onRun;

  @override
  Widget build(BuildContext context) {
    final icmp = isIcmpProto(proto);
    final p = CockpitPalette.of(context);
    return AppPage(
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(18),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 14,
              children: [
                const CockpitPanelHeader(
                  icon: Icons.troubleshoot_rounded,
                  title: 'Access preview',
                  subtitle: 'Simulate whether traffic is allowed by the saved draft vs active policy.',
                ),
                if (dirty)
                  StudioBannerNote(
                    tone: PillTone.warn,
                    text: tr(
                      context,
                      'Save the draft first so server-side access preview evaluates your latest edits.',
                    ),
                  ),
                if (error case final err?) FailureText(err),
                CockpitResponsiveGrid(
                  minItemWidth: 210,
                  maxColumns: 4,
                  spacing: 10,
                  children: [
                    TextField(
                      controller: src,
                      decoration: InputDecoration(
                        labelText: tr(context, 'Source node or IP'),
                        hintText: 'node-a / 10.77.0.2',
                      ),
                    ),
                    TextField(
                      controller: dst,
                      decoration: InputDecoration(
                        labelText: tr(context, 'Destination node or IP'),
                        hintText: 'node-b / 10.77.0.5',
                      ),
                    ),
                    DropdownButtonFormField<String>(
                      initialValue: proto,
                      decoration: InputDecoration(
                        labelText: tr(context, 'Protocol'),
                      ),
                      items: const [
                        DropdownMenuItem(value: 'tcp', child: Text('TCP')),
                        DropdownMenuItem(value: 'udp', child: Text('UDP')),
                        DropdownMenuItem(value: 'icmp', child: Text('ICMP')),
                        DropdownMenuItem(
                          value: 'icmpv6',
                          child: Text('ICMPv6'),
                        ),
                      ],
                      onChanged: (v) {
                        if (v != null) onProtoChanged(v);
                      },
                    ),
                    TextField(
                      controller: port,
                      enabled: !icmp,
                      keyboardType: TextInputType.number,
                      decoration: InputDecoration(
                        labelText: tr(context, 'Port'),
                        hintText: icmp ? '*' : '443',
                      ),
                    ),
                  ],
                ),
                Wrap(
                  spacing: 6,
                  runSpacing: 6,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    for (final chip in const [
                      (label: 'SSH · 22', proto: 'tcp', port: '22'),
                      (label: 'HTTP · 80', proto: 'tcp', port: '80'),
                      (label: 'HTTPS · 443', proto: 'tcp', port: '443'),
                      (label: '8443', proto: 'tcp', port: '8443'),
                      (label: 'ICMP', proto: 'icmp', port: ''),
                    ])
                      ActionChip(
                        label: Text(chip.label),
                        onPressed: () => onQuickChip(chip.proto, chip.port),
                      ),
                    const SizedBox(width: 8),
                    CockpitActionButton(
                      label: tr(context, 'Test connectivity'),
                      icon: Icons.play_arrow_rounded,
                      onPressed: busy ? null : onRun,
                    ),
                  ],
                ),
                if (result case final res?)
                  Container(
                    padding: const EdgeInsets.all(14),
                    decoration: BoxDecoration(
                      color: p.cardSubtle,
                      borderRadius: BorderRadius.circular(12),
                      border: Border.all(color: p.borderStrong),
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      spacing: 10,
                      children: [
                        Wrap(
                          spacing: 10,
                          runSpacing: 8,
                          children: [
                            if (res['allowed'] is bool)
                              CockpitStatusPill(
                                label:
                                    '${tr(context, 'Draft')}: ${tr(context, res['allowed'] == true ? 'Allow' : 'Deny')}',
                                tone: res['allowed'] == true
                                    ? PillTone.ok
                                    : PillTone.danger,
                                dot: true,
                              ),
                            if (res['activeAllowed'] is bool)
                              CockpitStatusPill(
                                label:
                                    '${tr(context, 'Published')}: ${tr(context, res['activeAllowed'] == true ? 'Allow' : 'Deny')}',
                                tone: res['activeAllowed'] == true
                                    ? PillTone.ok
                                    : PillTone.danger,
                                dot: true,
                              ),
                          ],
                        ),
                        JsonView(res),
                      ],
                    ),
                  ),
              ],
            ),
          ),
        ),
      ],
    );
  }
}

class StudioRawDiffTab extends StatelessWidget {
  const StudioRawDiffTab({
    super.key,
    required this.analysis,
    required this.controller,
    required this.readOnly,
    required this.onChanged,
  });

  final Json analysis;
  final TextEditingController controller;
  final bool readOnly;
  final ValueChanged<String> onChanged;

  @override
  Widget build(BuildContext context) => AppPage(
    children: [
      Card(
        child: Padding(
          padding: const EdgeInsets.all(18),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            spacing: 12,
            children: [
              const CockpitPanelHeader(
                icon: Icons.compare_arrows_rounded,
                title: 'Server analysis & diff',
              ),
              JsonView(analysis),
            ],
          ),
        ),
      ),
      Card(
        child: Padding(
          padding: const EdgeInsets.all(18),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            spacing: 12,
            children: [
              const CockpitPanelHeader(
                icon: Icons.code_rounded,
                title: 'Policy source',
              ),
              PolicySourceField(
                controller: controller,
                readOnly: readOnly,
                onChanged: onChanged,
              ),
            ],
          ),
        ),
      ),
    ],
  );
}

class StudioBannerNote extends StatelessWidget {
  const StudioBannerNote({super.key, required this.tone, required this.text});

  final PillTone tone;
  final String text;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final (fg, bg) = switch (tone) {
      PillTone.danger => (p.danger, p.dangerSoft),
      PillTone.warn => (p.warn, p.warnSoft),
      PillTone.ok => (p.ok, p.okSoft),
      _ => (p.indigo, Theme.of(context).colorScheme.secondaryContainer),
    };
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      decoration: BoxDecoration(
        color: bg,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: fg.withValues(alpha: .35)),
      ),
      child: Text(
        text,
        style: TextStyle(color: fg, fontWeight: FontWeight.w500, fontSize: 13),
      ),
    );
  }
}

class _MemberRow extends StatelessWidget {
  const _MemberRow({
    required this.member,
    required this.onSetUpExit,
    required this.onEdit,
    required this.onRemove,
    required this.dangerColor,
    required this.removeLabel,
  });

  final Json member;
  final VoidCallback? onSetUpExit;
  final VoidCallback onEdit;
  final VoidCallback onRemove;
  final Color dangerColor;
  final String removeLabel;

  @override
  Widget build(BuildContext context) {
    final tags = (member['tags'] as List? ?? const [])
        .map((e) => '$e')
        .toList();
    final routes = (member['routes'] as List? ?? const [])
        .map((e) => '$e')
        .toList();
    final isExit = routes.contains('0.0.0.0/0') || routes.contains('::/0');
    final editLabel = tr(context, 'Edit member');
    final removeLabel = tr(context, this.removeLabel);
    return ListTile(
      contentPadding: const EdgeInsets.symmetric(vertical: 4),
      leading: const RecordIcon(Icons.devices_outlined),
      title: Wrap(
        spacing: 6,
        runSpacing: 4,
        crossAxisAlignment: WrapCrossAlignment.center,
        children: [
          Text(
            '${member['name'] ?? member['nodeKey']}',
            style: Theme.of(context).textTheme.titleSmall,
          ),
          if (isExit)
            CockpitStatusPill(
              label: tr(context, 'Exit node'),
              tone: PillTone.info,
              compact: true,
            ),
          for (final tag in tags)
            CockpitStatusPill(
              label: tag,
              tone: PillTone.neutral,
              compact: true,
            ),
          if (onSetUpExit != null)
            TextButton(
              onPressed: onSetUpExit,
              style: compactCockpitButtonStyle(context),
              child: Text(tr(context, 'Set up IPv4 exit')),
            ),
        ],
      ),
      subtitle: Text(
        [
          if (member['ipv4'] != null) '${member['ipv4']}',
          if (routes.isNotEmpty) routes.join(', '),
        ].join(' · '),
        style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
      ),
      trailing: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Semantics(
            container: true,
            button: true,
            label: editLabel,
            onTap: onEdit,
            excludeSemantics: true,
            child: IconButton(
              tooltip: editLabel,
              icon: const Icon(Icons.edit_outlined, size: 18),
              onPressed: onEdit,
            ),
          ),
          Semantics(
            container: true,
            button: true,
            label: removeLabel,
            onTap: onRemove,
            excludeSemantics: true,
            child: IconButton(
              tooltip: removeLabel,
              icon: Icon(Icons.delete_outline, size: 18, color: dangerColor),
              onPressed: onRemove,
            ),
          ),
        ],
      ),
    );
  }
}
