import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import '../services/managed.dart';
import 'cockpit_widgets.dart';
import 'policy_acl_helpers.dart';
import 'policy_studio.dart';
import 'shared.dart';
import 'theme.dart';

class ManagedPolicyPage extends StatelessWidget {
  const ManagedPolicyPage(this.api, {super.key});
  final ManagedNetwork api;

  @override
  Widget build(BuildContext context) =>
      DataPage<({List<Json> drafts, Json active})>(
        title: 'Policy',
        description: 'Review drafts before publishing signed network changes.',
        desktopPanel: false,
        load: () async {
          final results = await Future.wait<Object?>([
            api.client.call('GET', '/drafts'),
            api.client.call('GET', '/policy/active'),
          ]);
          return (
            drafts: rows(results[0]),
            active: results[1] as Json? ?? const {},
          );
        },
        builder: (context, bundle, run, busy) {
          final drafts = bundle.drafts;
          final snapshot = bundle.active['snapshot'] as Json? ?? const {};
          final version = snapshot['version'];
          final members = readPolicyMembers(snapshot);
          final acls = readAclRules(snapshot);
          final expires = localTimestamp(context, snapshot['expiresAt']);

          return [
            CockpitResponsiveGrid(
              minItemWidth: 195,
              maxColumns: 4,
              children: [
                CockpitKpiCard(
                  icon: Icons.verified_user_outlined,
                  label: tr(context, 'Policy version'),
                  value: version == null ? '—' : 'v$version',
                  tone: version == null ? PillTone.neutral : PillTone.ok,
                  subtitle: expires != null
                      ? '${tr(context, 'Expires')} · $expires'
                      : tr(context, 'Active signed policy'),
                ),
                CockpitKpiCard(
                  icon: Icons.edit_document,
                  label: tr(context, 'Unsigned drafts'),
                  value: '${drafts.length}',
                  tone: drafts.isNotEmpty ? PillTone.warn : PillTone.neutral,
                  subtitle: tr(context, 'Pending review & signing'),
                ),
                CockpitKpiCard(
                  icon: Icons.rule_rounded,
                  label: tr(context, 'ACL rules'),
                  value: '${acls.length}',
                  tone: PillTone.info,
                  subtitle: tr(context, 'Compiled mesh access rules'),
                ),
                CockpitKpiCard(
                  icon: Icons.devices_outlined,
                  label: tr(context, 'Members'),
                  value: '${members.length}',
                  tone: PillTone.ok,
                  subtitle: tr(context, 'Signed mesh members'),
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
                    CockpitPanelHeader(
                      icon: Icons.policy_outlined,
                      title: 'Drafts & signed policy',
                      trailing: Wrap(
                        spacing: 8,
                        runSpacing: 8,
                        children: [
                          CockpitActionButton(
                            label: tr(context, 'New draft'),
                            icon: Icons.add_rounded,
                            compact: true,
                            onPressed: busy
                                ? null
                                : () => run(() async {
                                    final name = await _askText(
                                      context,
                                      'Draft name',
                                    );
                                    if (name == null || !context.mounted) return;
                                    final draft = await api.createDraft(name);
                                    if (context.mounted) {
                                      await reviewDraft(context, api, draft);
                                    }
                                  }),
                          ),
                          OutlinedButton.icon(
                            onPressed: busy
                                ? null
                                : () => run(() async {
                                    final imported = await _askImport(context);
                                    if (imported == null || !context.mounted) {
                                      return;
                                    }
                                    final draft = await api.createDraft(
                                      imported.name,
                                      policy: imported.policy,
                                    );
                                    if (context.mounted) {
                                      await reviewDraft(context, api, draft);
                                    }
                                  }),
                            icon: const Icon(Icons.upload_file_outlined, size: 16),
                            label: Text(tr(context, 'Import policy')),
                          ),
                          OutlinedButton.icon(
                            onPressed: busy
                                ? null
                                : () => run(() async {
                                    if (await confirm(
                                      context,
                                      'Renew authorization',
                                    )) {
                                      await api.client.call(
                                        'POST',
                                        '/policy/renew',
                                      );
                                    }
                                  }),
                            icon: const Icon(Icons.autorenew_rounded, size: 16),
                            label: Text(tr(context, 'Renew authorization')),
                          ),
                          OutlinedButton.icon(
                            onPressed: busy
                                ? null
                                : () => run(() async {
                                    final trust = await api.client.call(
                                      'GET',
                                      '/trust',
                                    );
                                    if (!context.mounted) return;
                                    await showValue(
                                      context,
                                      'Trust document',
                                      prettyJson(trust),
                                    );
                                  }, reload: false),
                            icon: const Icon(Icons.verified_outlined, size: 16),
                            label: Text(tr(context, 'Trust document')),
                          ),
                          OutlinedButton.icon(
                            onPressed: busy
                                ? null
                                : () => run(() async {
                                    await showValue(
                                      context,
                                      'Active signed policy',
                                      prettyJson(bundle.active),
                                    );
                                  }, reload: false),
                            icon: const Icon(
                              Icons.description_outlined,
                              size: 16,
                            ),
                            label: Text(tr(context, 'Active signed policy')),
                          ),
                        ],
                      ),
                    ),
                    if (drafts.isEmpty)
                      const EmptyState(icon: Icons.policy_outlined)
                    else
                      Column(
                        children: [
                          for (final draft in drafts) ...[
                            const Divider(height: 1),
                            ListTile(
                              contentPadding: const EdgeInsets.symmetric(
                                vertical: 4,
                              ),
                              leading: const RecordIcon(Icons.policy_outlined),
                              title: Text(
                                '${draft['name']}',
                                style: Theme.of(context).textTheme.titleSmall,
                              ),
                              subtitle: Text(
                                localTimestamp(context, draft['updatedAt']) ??
                                    '—',
                              ),
                              trailing: FilledButton.tonalIcon(
                                onPressed: busy
                                    ? null
                                    : () => run(() async {
                                        final loaded = await api.loadDraft(
                                          draft['id'] as String,
                                        );
                                        if (context.mounted) {
                                          await reviewDraft(
                                            context,
                                            api,
                                            loaded,
                                          );
                                        }
                                      }),
                                icon: const Icon(
                                  Icons.open_in_new_rounded,
                                  size: 16,
                                ),
                                label: Text(tr(context, 'Review draft')),
                              ),
                              onTap: busy
                                  ? null
                                  : () => run(() async {
                                      final loaded = await api.loadDraft(
                                        draft['id'] as String,
                                      );
                                      if (context.mounted) {
                                        await reviewDraft(context, api, loaded);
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
}

Future<void> reviewDraft(
  BuildContext context,
  ManagedNetwork api,
  PolicyDraft draft,
) => Navigator.of(context).push<void>(
  MaterialPageRoute(builder: (_) => PolicyDraftStudio(api: api, draft: draft)),
);

class PolicySourceField extends StatelessWidget {
  const PolicySourceField({
    super.key,
    required this.controller,
    required this.readOnly,
    this.label = 'Policy source',
    this.onChanged,
  });

  final TextEditingController controller;
  final bool readOnly;
  final String label;
  final ValueChanged<String>? onChanged;

  @override
  Widget build(BuildContext context) => TextField(
    controller: controller,
    readOnly: readOnly,
    minLines: 14,
    maxLines: 26,
    style: const TextStyle(fontFamily: 'monospace', fontSize: 12.5),
    decoration: InputDecoration(
      labelText: tr(context, label),
      alignLabelWithHint: true,
    ),
    onChanged: onChanged,
  );
}

Future<String?> _askText(BuildContext context, String label) async {
  final form = GlobalKey<FormState>();
  String? value;
  return showDialog<String>(
    context: context,
    builder: (context) => AlertDialog(
      title: Text(tr(context, label)),
      content: Form(
        key: form,
        child: TextFormField(
          autofocus: true,
          maxLength: 64,
          decoration: InputDecoration(labelText: tr(context, label)),
          validator: (text) => requiredText(context, text),
          onSaved: (text) => value = text!.trim(),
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
            Navigator.pop(context, value);
          },
          child: Text(tr(context, 'Continue')),
        ),
      ],
    ),
  );
}

Future<({String name, Json policy})?> _askImport(BuildContext context) async {
  final form = GlobalKey<FormState>();
  var name = '';
  Json? policy;
  return showDialog<({String name, Json policy})>(
    context: context,
    builder: (context) => AlertDialog(
      title: Text(tr(context, 'Import policy')),
      scrollable: true,
      content: SizedBox(
        width: 520,
        child: Form(
          key: form,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            spacing: 12,
            children: [
              TextFormField(
                autofocus: true,
                maxLength: 64,
                decoration: InputDecoration(
                  labelText: tr(context, 'Draft name'),
                ),
                validator: (value) => requiredText(context, value),
                onSaved: (value) => name = value!.trim(),
              ),
              TextFormField(
                minLines: 8,
                maxLines: 14,
                style: const TextStyle(fontFamily: 'monospace', fontSize: 12.5),
                decoration: InputDecoration(
                  labelText: tr(context, 'Policy source'),
                  alignLabelWithHint: true,
                ),
                validator: (value) => parsePolicy(value ?? '') == null
                    ? tr(context, 'Enter a JSON object.')
                    : null,
                onSaved: (value) => policy = parsePolicy(value!),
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
            Navigator.pop(context, (name: name, policy: policy!));
          },
          child: Text(tr(context, 'Continue')),
        ),
      ],
    ),
  );
}
