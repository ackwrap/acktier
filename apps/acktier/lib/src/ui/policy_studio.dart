import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import '../services/managed.dart';
import 'cockpit_widgets.dart';
import 'policy_acl_helpers.dart';
import 'policy_acl_modals.dart';
import 'policy_studio_acl.dart';
import 'policy_studio_chrome.dart';
import 'policy_studio_tabs.dart';
import 'shared.dart';
import 'theme.dart';

class PolicyDraftStudio extends StatefulWidget {
  const PolicyDraftStudio({super.key, required this.api, required this.draft});

  final ManagedNetwork api;
  final PolicyDraft draft;

  @override
  State<PolicyDraftStudio> createState() => _PolicyDraftStudioState();
}

class _PolicyDraftStudioState extends State<PolicyDraftStudio>
    with SingleTickerProviderStateMixin {
  late PolicyDraft _draft = widget.draft;
  late Json _working = deepCloneJson(widget.draft.policy);
  late final TextEditingController _rawJson = TextEditingController(
    text: prettyJson(widget.draft.policy),
  );
  late final TabController _tabs = TabController(length: 5, vsync: this)
    ..addListener(() {
      if (mounted) setState(() {});
    });

  String _aclQuery = '';

  final _dnsDomain = TextEditingController();
  final _dnsServers = TextEditingController();
  final _stunPrimary = TextEditingController();
  final _stunSecondary = TextEditingController();

  final _previewSrc = TextEditingController();
  final _previewDst = TextEditingController();
  final _previewPort = TextEditingController(text: '443');
  String _previewProto = 'tcp';
  Json? _previewResult;
  bool _previewBusy = false;
  Object? _previewError;

  Object? _error;
  bool _busy = false;
  bool _dirty = false;

  @override
  void initState() {
    super.initState();
    _syncFormControllersFromWorking();
  }

  @override
  void dispose() {
    _tabs.dispose();
    _rawJson.dispose();
    _dnsDomain.dispose();
    _dnsServers.dispose();
    _stunPrimary.dispose();
    _stunSecondary.dispose();
    _previewSrc.dispose();
    _previewDst.dispose();
    _previewPort.dispose();
    super.dispose();
  }

  void _syncFormControllersFromWorking() {
    final dns = ensureDnsMap(_working);
    _dnsDomain.text = '${dns['baseDomain'] ?? ''}';
    _dnsServers.text = (dns['nameservers'] as List? ?? const []).join(', ');
    final stun = _working['stun'] as Json? ?? const {};
    _stunPrimary.text = '${stun['primary'] ?? ''}';
    _stunSecondary.text = '${stun['secondary'] ?? ''}';
    final members = readPolicyMembers(_working);
    if (_previewSrc.text.isEmpty && members.isNotEmpty) {
      _previewSrc.text =
          '${members.first['name'] ?? members.first['ipv4'] ?? ''}';
    }
    if (_previewDst.text.isEmpty && members.length > 1) {
      _previewDst.text = '${members[1]['name'] ?? members[1]['ipv4'] ?? ''}';
    }
  }

  void _mutatePolicy(void Function(Json policy) fn) {
    setState(() {
      fn(_working);
      _rawJson.text = prettyJson(_working);
      _dirty = true;
      _error = null;
    });
  }

  List<String> _selectorSuggestions() {
    final out = <String>['*', 'autogroup:internet'];
    for (final g in readAclGroups(_working).keys) {
      out.add(g);
    }
    for (final h in readAclHosts(_working).keys) {
      out.add(h);
    }
    for (final m in readPolicyMembers(_working)) {
      for (final tag in (m['tags'] as List? ?? const [])) {
        final s = '$tag';
        if (!out.contains(s)) out.add(s);
      }
      final name = '${m['name'] ?? ''}'.trim();
      if (name.isNotEmpty && !out.contains(name)) out.add(name);
    }
    return out;
  }

  Future<void> _addRuleDialog() async {
    _tabs.animateTo(0);
    final created = await showAclRuleDialog(
      context,
      suggestions: _selectorSuggestions(),
    );
    if (created == null) return;
    _mutatePolicy((policy) {
      final acl = ensureAclMap(policy);
      final list = readAclRules(policy)..add(created);
      acl['acls'] = list;
    });
  }

  Future<void> _quickWizardDialog() async {
    _tabs.animateTo(0);
    final added = await showQuickRuleWizardDialog(
      context,
      suggestions: _selectorSuggestions(),
    );
    if (added == null || added.isEmpty) return;
    _mutatePolicy((policy) {
      final acl = ensureAclMap(policy);
      final list = readAclRules(policy)..addAll(added);
      acl['acls'] = list;
    });
  }

  Future<void> _save() async {
    final parsed = parsePolicy(_rawJson.text);
    if (parsed == null) {
      setState(
        () => _error = const AppFailure(
          'invalid_policy',
          'Provide a JSON policy with members, ACL, and DNS.',
        ),
      );
      return;
    }
    await _run(() async {
      final saved = await widget.api.saveDraft(_draft, parsed);
      if (!mounted) return;
      setState(() {
        _draft = saved;
        _working = deepCloneJson(saved.policy);
        _rawJson.text = prettyJson(saved.policy);
        _syncFormControllersFromWorking();
        _dirty = false;
      });
      showNotice(context, 'Saved');
    });
  }

  Future<void> _reload() async {
    if (_dirty && !await confirm(context, 'Discard unsaved changes?')) return;
    await _run(() async {
      final loaded = await widget.api.loadDraft(_draft.id);
      if (!mounted) return;
      setState(() {
        _draft = loaded;
        _working = deepCloneJson(loaded.policy);
        _rawJson.text = prettyJson(loaded.policy);
        _syncFormControllersFromWorking();
        _dirty = false;
      });
    });
  }

  Future<void> _publish() async {
    if (!await confirm(
      context,
      'Publish saved draft',
      detail: 'Publish this reviewed draft to all devices?',
    )) {
      return;
    }
    await _run(() async {
      await widget.api.publishDraft(_draft);
      if (!mounted) return;
      showNotice(context, 'Published');
      Navigator.pop(context);
    });
  }

  Future<void> _delete() async {
    if (!await confirm(context, 'Delete draft')) return;
    await _run(() async {
      await widget.api.deleteDraft(_draft);
      if (!mounted) return;
      Navigator.pop(context);
    });
  }

  Future<void> _runPreview() async {
    if (_previewBusy) return;
    final src = _previewSrc.text.trim();
    final dst = _previewDst.text.trim();
    if (src.isEmpty || dst.isEmpty) {
      setState(
        () => _previewError = const AppFailure(
          'invalid_preview',
          'Enter both source and destination to preview access.',
        ),
      );
      return;
    }
    setState(() {
      _previewBusy = true;
      _previewError = null;
    });
    try {
      final port = isIcmpProto(_previewProto)
          ? null
          : int.tryParse(_previewPort.text.trim());
      final res = await widget.api.previewAccess(
        _draft,
        src: src,
        dst: dst,
        proto: _previewProto,
        port: port,
      );
      if (mounted) setState(() => _previewResult = res);
    } catch (error) {
      if (mounted) setState(() => _previewError = error);
    } finally {
      if (mounted) setState(() => _previewBusy = false);
    }
  }

  Future<void> _run(Future<void> Function() task) async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await task();
    } catch (error) {
      if (mounted) setState(() => _error = error);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final rules = readAclRules(_working);
    final allowCount = rules.where((r) => r['action'] != 'deny').length;
    final denyCount = rules.length - allowCount;
    final groups = readAclGroups(_working);
    final hosts = readAclHosts(_working);
    final members = readPolicyMembers(_working);
    final errors = (_draft.analysis['errors'] as List? ?? const []);
    final canPublish = !_busy && !_dirty && _draft.valid && !_draft.stale;
    final dns = _working['dns'] as Map? ?? const {};

    final centerStage = Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 6),
            child: TabBar(
              controller: _tabs,
              isScrollable: true,
              tabAlignment: TabAlignment.start,
              tabs: [
                Tab(text: '${tr(context, 'ACL rules')} (${rules.length})'),
                Tab(
                  text:
                      '${tr(context, 'Members & routes')} (${members.length})',
                ),
                Tab(text: tr(context, 'DNS & STUN')),
                Tab(text: tr(context, 'Access preview')),
                Tab(text: tr(context, 'Raw JSON & diff')),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        Expanded(
          child: TabBarView(
            controller: _tabs,
            children: [
              StudioAclTab(
                rules: rules,
                groups: groups,
                hosts: hosts,
                query: _aclQuery,
                onQueryChanged: (v) => setState(() => _aclQuery = v),
                suggestions: _selectorSuggestions(),
                mutatePolicy: _mutatePolicy,
              ),
              StudioMembersTab(members: members, mutatePolicy: _mutatePolicy),
              StudioDnsStunTab(
                magicDns: dns['magicDNS'] == true,
                dnsDomain: _dnsDomain,
                dnsServers: _dnsServers,
                stunPrimary: _stunPrimary,
                stunSecondary: _stunSecondary,
                mutatePolicy: _mutatePolicy,
              ),
              StudioPreviewTab(
                dirty: _dirty,
                busy: _previewBusy,
                error: _previewError,
                src: _previewSrc,
                dst: _previewDst,
                port: _previewPort,
                proto: _previewProto,
                result: _previewResult,
                onProtoChanged: (v) => setState(() => _previewProto = v),
                onQuickChip: (proto, port) => setState(() {
                  _previewProto = proto;
                  _previewPort.text = port;
                }),
                onRun: _runPreview,
              ),
              StudioRawDiffTab(
                analysis: _draft.analysis,
                controller: _rawJson,
                readOnly: _busy,
                onChanged: (text) {
                  setState(() {
                    _dirty = true;
                    final parsed = parsePolicy(text);
                    if (parsed != null) {
                      _working = deepCloneJson(parsed);
                      _syncFormControllersFromWorking();
                    }
                  });
                },
              ),
            ],
          ),
        ),
      ],
    );

    return PopScope(
      canPop: !_dirty,
      onPopInvokedWithResult: (didPop, _) async {
        if (didPop) return;
        if (await confirm(context, 'Discard unsaved changes?') &&
            context.mounted) {
          Navigator.pop(context);
        }
      },
      child: Scaffold(
        appBar: AppBar(
          title: Row(
            spacing: 10,
            children: [
              Expanded(
                child: Text(
                  '${tr(context, 'Review draft')} · ${_draft.name}',
                  overflow: TextOverflow.ellipsis,
                ),
              ),
              if (_dirty)
                CockpitStatusPill(
                  label: tr(context, 'Unsaved changes'),
                  tone: PillTone.warn,
                  dot: true,
                  compact: true,
                ),
            ],
          ),
          actions: [
            IconButton(
              onPressed: _busy ? null : _reload,
              tooltip: tr(context, 'Reload draft'),
              icon: const Icon(Icons.refresh_rounded, size: 20),
            ),
            IconButton(
              onPressed: _busy ? null : _delete,
              tooltip: tr(context, 'Delete draft'),
              icon: Icon(
                Icons.delete_outline_rounded,
                color: p.danger,
                size: 20,
              ),
            ),
            const SizedBox(width: 6),
          ],
        ),
        body: Column(
          children: [
            if (_busy) const LinearProgressIndicator(),
            Padding(
              padding: const EdgeInsets.fromLTRB(18, 12, 18, 4),
              child: Center(
                child: ConstrainedBox(
                  constraints: const BoxConstraints(
                    maxWidth: desktopContentWidth,
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    spacing: 10,
                    children: [
                      if (_error case final error?) FailureText(error),
                      if (_draft.stale)
                        StudioBannerNote(
                          tone: PillTone.warn,
                          text: tr(
                            context,
                            'This draft is stale. Start from the current policy and review changes again.',
                          ),
                        ),
                      if (!_draft.valid)
                        StudioBannerNote(
                          tone: PillTone.danger,
                          text: errors.isEmpty
                              ? tr(
                                  context,
                                  'Fix the draft errors before publishing.',
                                )
                              : errors.map((e) => '$e').join(' · '),
                        ),
                      PolicyTopKpisBar(
                        statusLabel: _draft.stale
                            ? tr(context, 'Stale')
                            : (_draft.valid
                                  ? tr(context, 'Valid')
                                  : tr(context, 'Invalid')),
                        statusSubtitle: _dirty
                            ? tr(context, 'Save before publishing')
                            : tr(context, 'Ready for review'),
                        statusTone: _draft.stale
                            ? PillTone.warn
                            : (_draft.valid ? PillTone.ok : PillTone.danger),
                        ruleCount: rules.length,
                        allowCount: allowCount,
                        denyCount: denyCount,
                        groupCount: groups.length,
                        hostCount: hosts.length,
                        memberCount: members.length,
                        totalHits: 0,
                        dropHits: 0,
                      ),
                    ],
                  ),
                ),
              ),
            ),
            Expanded(
              child: PolicyThreeColumnFrame(
                selectedIndex: _tabs.index,
                navItems: [
                  (
                    icon: Icons.shield_outlined,
                    label: tr(context, 'ACL rules'),
                  ),
                  (
                    icon: Icons.groups_outlined,
                    label: tr(context, 'Members & routes'),
                  ),
                  (
                    icon: Icons.language_rounded,
                    label: tr(context, 'DNS & STUN'),
                  ),
                  (
                    icon: Icons.troubleshoot_rounded,
                    label: tr(context, 'Access preview'),
                  ),
                  (
                    icon: Icons.code_rounded,
                    label: tr(context, 'Raw JSON & diff'),
                  ),
                ],
                onSelectIndex: _tabs.animateTo,
                onAddRule: _addRuleDialog,
                onQuickWizard: _quickWizardDialog,
                onPrimaryPublish: canPublish ? _publish : null,
                primaryPublishLabel: 'Publish saved draft',
                centerStage: centerStage,
                rules: rules,
                totalHits: 0,
                dropHits: 0,
                version: 1,
              ),
            ),
            DecoratedBox(
              decoration: BoxDecoration(
                color: p.card,
                border: Border(top: BorderSide(color: p.border)),
              ),
              child: SafeArea(
                top: false,
                child: Padding(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 18,
                    vertical: 10,
                  ),
                  child: Center(
                    child: ConstrainedBox(
                      constraints: const BoxConstraints(
                        maxWidth: desktopContentWidth,
                      ),
                      child: Wrap(
                        alignment: WrapAlignment.spaceBetween,
                        crossAxisAlignment: WrapCrossAlignment.center,
                        spacing: 12,
                        runSpacing: 8,
                        children: [
                          Text(
                            _dirty
                                ? tr(
                                    context,
                                    'Unsaved edits — click Save and validate before publishing.',
                                  )
                                : tr(
                                    context,
                                    'Review draft changes and publish to push a signed snapshot.',
                                  ),
                            style: Theme.of(context).textTheme.bodySmall,
                          ),
                          Wrap(
                            spacing: 8,
                            runSpacing: 8,
                            children: [
                              OutlinedButton.icon(
                                onPressed: _busy ? null : _save,
                                icon: const Icon(Icons.save_outlined, size: 16),
                                label: Text(tr(context, 'Save and validate')),
                              ),
                              CockpitActionButton(
                                label: tr(context, 'Publish saved draft'),
                                icon: Icons.publish_rounded,
                                onPressed: canPublish ? _publish : null,
                              ),
                            ],
                          ),
                        ],
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}
