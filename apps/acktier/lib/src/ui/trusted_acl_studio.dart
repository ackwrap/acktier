import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import '../services/desktop.dart';
import '../services/local_node.dart';
import '../services/managed.dart';
import 'cockpit_widgets.dart';
import 'enrollment.dart';
import 'managed_policy.dart';
import 'policy_acl_helpers.dart';
import 'policy_acl_modals.dart';
import 'policy_studio_acl.dart';
import 'policy_studio_chrome.dart';
import 'policy_studio_tabs.dart';
import 'shared.dart';
import 'theme.dart';
import 'trusted_device_records.dart';

class TrustedAclStudio extends StatefulWidget {
  const TrustedAclStudio({
    super.key,
    required this.identity,
    required this.executable,
    required this.centerUrl,
    this.status,
    this.initialPolicy,
    this.onPublishOverride,
    this.onRenewOverride,
    this.onConnectCenter,
    this.visible = true,
  });

  final TrustedNodeIdentity identity;
  final String executable;
  final String? centerUrl;
  final Json? status;
  final Json? initialPolicy;
  final Future<String> Function(String source)? onPublishOverride;
  final Future<String> Function()? onRenewOverride;
  final VoidCallback? onConnectCenter;
  final bool visible;

  @override
  State<TrustedAclStudio> createState() => _TrustedAclStudioState();
}

class _TrustedAclStudioState extends State<TrustedAclStudio>
    with SingleTickerProviderStateMixin {
  late final TabController _tabs = TabController(length: 5, vsync: this)
    ..addListener(() {
      if (mounted) setState(() {});
    });
  late Json _working;
  late int _version;
  late final TextEditingController _rawJson;
  final _dnsDomain = TextEditingController();
  final _dnsServers = TextEditingController();
  final _stunPrimary = TextEditingController();
  final _stunSecondary = TextEditingController();

  String _aclQuery = '';
  bool _busy = false;
  bool _dirty = false;
  Object? _error;
  String? _lastOutput;

  @override
  void initState() {
    super.initState();
    _version = widget.identity.version;
    final loaded =
        widget.initialPolicy ??
        readTrustedPolicyFile(widget.identity.directory) ??
        _emptyPolicy();
    _working = deepCloneJson(loaded);
    _rawJson = TextEditingController(text: prettyJson(_working));
    _syncControllers();
  }

  @override
  void didUpdateWidget(covariant TrustedAclStudio oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.identity.directory != widget.identity.directory) {
      _reloadFromDisk();
    } else if (oldWidget.identity.version != widget.identity.version) {
      if (!_dirty) _reloadFromDisk();
    }
  }

  @override
  void dispose() {
    _tabs.dispose();
    _rawJson.dispose();
    _dnsDomain.dispose();
    _dnsServers.dispose();
    _stunPrimary.dispose();
    _stunSecondary.dispose();
    super.dispose();
  }

  static Json _emptyPolicy() => <String, dynamic>{
    'members': <dynamic>[],
    'acl': <String, dynamic>{
      'groups': <String, dynamic>{},
      'hosts': <String, dynamic>{},
      'acls': <dynamic>[],
    },
    'dns': <String, dynamic>{
      'enableMagicDNS': false,
      'magicDNSSuffix': '',
      'nameservers': <dynamic>[],
    },
  };

  void _syncControllers() {
    final dns = _working['dns'] as Map? ?? const {};
    _dnsDomain.text = '${dns['magicDNSSuffix'] ?? ''}';
    _dnsServers.text = (dns['nameservers'] as List? ?? const []).join(', ');
    _stunPrimary.text = '${_working['stunAddr'] ?? ''}';
    _stunSecondary.text = '${_working['stunAltAddr'] ?? ''}';
  }

  void _reloadFromDisk() {
    final loaded =
        widget.initialPolicy ??
        readTrustedPolicyFile(widget.identity.directory) ??
        _emptyPolicy();
    setState(() {
      _version = _readVersion();
      _working = deepCloneJson(loaded);
      _rawJson.text = prettyJson(_working);
      _syncControllers();
      _dirty = false;
      _error = null;
    });
  }

  int _readVersion() =>
      inspectTrustedNodeDir(widget.identity.directory)?.version ??
      widget.identity.version;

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

  TrustedNode? get _node {
    final server = widget.centerUrl;
    if (server == null) return null;
    return TrustedNode(
      DesktopDaemon(widget.executable),
      centerOrigin(server),
      widget.identity.directory,
    );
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

  Future<void> _publish() async {
    final node = _node;
    final publish = widget.onPublishOverride;
    if (_busy || (node == null && publish == null)) return;
    if (parsePolicy(_rawJson.text) == null) {
      setState(
        () => _error = const AppFailure(
          'invalid_policy',
          'Provide a JSON policy with members, ACL, and DNS.',
        ),
      );
      return;
    }
    if (!await confirm(
      context,
      'Publish network policy',
      detail: 'Replace active policy with this complete policy?',
    )) {
      return;
    }
    if (!mounted || _busy) return;
    final source = _rawJson.text;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final out = publish != null
          ? await publish(source)
          : await node!.apply(source, expectedVersion: _version);
      if (!mounted) return;
      setState(() {
        _lastOutput = out.trim();
        _dirty = _rawJson.text != source;
        _version = _readVersion();
      });
      showNotice(context, 'Published');
    } catch (error) {
      if (mounted) setState(() => _error = error);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _approveDevice(TrustedNode node, Json request) async {
    if (_busy) return;
    final approval = await confirmTrustedDevice(context, request);
    if (!mounted || _busy || approval == null) return;
    final source = _rawJson.text;
    final draft = parsePolicy(source);
    if (draft == null) {
      setState(() => _error = const AppFailure('invalid_policy'));
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final member = await node.prepareMember(
        draft,
        approval.key,
        approval.name,
      );
      if (!mounted) return;
      if (_rawJson.text != source) throw const AppFailure('draft_changed');
      _mutatePolicy((policy) {
        policy['members'] = readPolicyMembers(policy)..add(member);
      });
      showNotice(context, 'Device added to draft. Publish to approve access.');
    } catch (error) {
      if (mounted) setState(() => _error = error);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _renew() async {
    final node = _node;
    if (_busy || (node == null && widget.onRenewOverride == null)) return;
    if (!await confirm(context, 'Renew authorization')) return;
    if (!mounted || _busy) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final out = widget.onRenewOverride != null
          ? await widget.onRenewOverride!()
          : await node!.command('renew');
      if (!mounted) return;
      setState(() {
        _lastOutput = out.trim();
        _version = _readVersion();
      });
      showNotice(context, 'Authorization renewed');
    } catch (error) {
      if (mounted) setState(() => _error = error);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final node = _node;
    final canPublish =
        !_busy && (node != null || widget.onPublishOverride != null);
    final canRenew = !_busy && (node != null || widget.onRenewOverride != null);
    final rules = readAclRules(_working);
    final allowCount = rules.where((r) => r['action'] != 'deny').length;
    final denyCount = rules.length - allowCount;
    final groups = readAclGroups(_working);
    final hosts = readAclHosts(_working);
    final members = readPolicyMembers(_working);
    final dns = _working['dns'] as Map? ?? const {};

    final totalHits = (widget.status?['gatewayProxiedPkts'] as num?)?.toInt();
    final droppedIn = (widget.status?['aclDroppedIn'] as num?)?.toInt();
    final droppedOut = (widget.status?['aclDroppedOut'] as num?)?.toInt();
    final dropHits = droppedIn == null || droppedOut == null
        ? null
        : droppedIn + droppedOut;

    final centerStage = Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 8,
              children: [
                TabBar(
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
                    Tab(text: tr(context, 'Enrollment')),
                    Tab(text: tr(context, 'Policy source')),
                  ],
                ),
                Wrap(
                  alignment: WrapAlignment.spaceBetween,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  spacing: 10,
                  runSpacing: 6,
                  children: [
                    Wrap(
                      spacing: 8,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: [
                        CockpitStatusPill(
                          label: _version > 0
                              ? 'v$_version'
                              : tr(context, 'Paired'),
                          tone: PillTone.ok,
                          dot: true,
                          compact: true,
                        ),
                        Text(
                          tr(context, 'Network owner'),
                          style: Theme.of(context).textTheme.bodySmall
                              ?.copyWith(color: p.muted),
                        ),
                        if (_dirty)
                          CockpitStatusPill(
                            label: tr(context, 'Unsaved changes'),
                            tone: PillTone.warn,
                            compact: true,
                          ),
                      ],
                    ),
                    Wrap(
                      spacing: 8,
                      runSpacing: 6,
                      children: [
                        OutlinedButton.icon(
                          onPressed: _busy ? null : _reloadFromDisk,
                          style: compactCockpitButtonStyle(context),
                          icon: const Icon(Icons.refresh_rounded, size: 15),
                          label: Text(tr(context, 'Reload')),
                        ),
                        OutlinedButton.icon(
                          onPressed: canRenew ? _renew : null,
                          style: compactCockpitButtonStyle(context),
                          icon: const Icon(Icons.autorenew_rounded, size: 15),
                          label: Text(tr(context, 'Renew authorization')),
                        ),
                        CockpitActionButton(
                          label: tr(context, 'Publish network policy'),
                          icon: Icons.verified_user_outlined,
                          compact: true,
                          onPressed: canPublish ? _publish : null,
                        ),
                      ],
                    ),
                  ],
                ),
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
              StudioMembersTab(
                members: members,
                mutatePolicy: _mutatePolicy,
                confirmRevocation: true,
                deviceRecords: node == null
                    ? null
                    : TrustedDeviceRecords(
                        key: ValueKey((
                          node.center,
                          node.directory,
                          widget.executable,
                        )),
                        node: node,
                        version: _version,
                        active: widget.visible && _tabs.index == 1,
                        stagedKeys: {
                          for (final member in members) member['nodeKey'],
                        },
                        onApprove: _busy
                            ? null
                            : (request) => _approveDevice(node, request),
                      ),
              ),
              StudioDnsStunTab(
                magicDns: dns['enableMagicDNS'] == true,
                dnsDomain: _dnsDomain,
                dnsServers: _dnsServers,
                stunPrimary: _stunPrimary,
                stunSecondary: _stunSecondary,
                mutatePolicy: _mutatePolicy,
                signedSource: true,
              ),
              if (node == null)
                const AppPage(
                  children: [EmptyState(icon: Icons.vpn_key_outlined)],
                )
              else
                EnrollmentPage(
                  key: ValueKey((
                    node.center,
                    node.directory,
                    widget.executable,
                  )),
                  list: () => node.list('key-list'),
                  create: node.createKey,
                  revoke: node.revokeKey,
                  joinServerHint: node.center.toString(),
                ),
              AppPage(
                children: [
                  Card(
                    child: Padding(
                      padding: const EdgeInsets.all(18),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        spacing: 12,
                        children: [
                          const CockpitPanelHeader(
                            icon: Icons.code_rounded,
                            title: 'Full policy JSON',
                          ),
                          PolicySourceField(
                            controller: _rawJson,
                            readOnly: _busy,
                            label: 'Full policy JSON',
                            onChanged: (text) {
                              setState(() {
                                _dirty = true;
                                final parsed = parsePolicy(text);
                                if (parsed != null) {
                                  _working = deepCloneJson(parsed);
                                  _syncControllers();
                                }
                              });
                            },
                          ),
                        ],
                      ),
                    ),
                  ),
                ],
              ),
            ],
          ),
        ),
      ],
    );

    return Column(
      children: [
        if (_busy) const LinearProgressIndicator(),
        Padding(
          padding: const EdgeInsets.fromLTRB(18, 14, 18, 6),
          child: Center(
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: desktopContentWidth),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                spacing: 10,
                children: [
                  if (_error case final error?) FailureText(error),
                  if (node == null && widget.onConnectCenter != null)
                    ButtonRow(
                      children: [
                        Text(
                          tr(
                            context,
                            'Connect the signing center to manage devices and publish policy.',
                          ),
                        ),
                        OutlinedButton.icon(
                          onPressed: widget.onConnectCenter,
                          icon: const Icon(Icons.link_rounded, size: 16),
                          label: Text(tr(context, 'Connect signing center')),
                        ),
                      ],
                    ),
                  if (_lastOutput case final out? when out.isNotEmpty)
                    StudioBannerNote(tone: PillTone.ok, text: out),
                  PolicyTopKpisBar(
                    statusLabel: _version > 0
                        ? 'v$_version'
                        : tr(context, 'Paired'),
                    statusSubtitle: tr(context, 'Network owner'),
                    statusTone: PillTone.ok,
                    ruleCount: rules.length,
                    allowCount: allowCount,
                    denyCount: denyCount,
                    groupCount: groups.length,
                    hostCount: hosts.length,
                    memberCount: members.length,
                    totalHits: totalHits,
                    dropHits: dropHits,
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
              (icon: Icons.shield_outlined, label: tr(context, 'ACL rules')),
              (
                icon: Icons.groups_outlined,
                label: tr(context, 'Members & routes'),
              ),
              (icon: Icons.language_rounded, label: tr(context, 'DNS & STUN')),
              (icon: Icons.vpn_key_outlined, label: tr(context, 'Enrollment')),
              (icon: Icons.code_rounded, label: tr(context, 'Policy source')),
            ],
            onSelectIndex: _tabs.animateTo,
            onAddRule: _addRuleDialog,
            onQuickWizard: _quickWizardDialog,
            onPrimaryPublish: canPublish ? _publish : null,
            primaryPublishLabel: 'Publish network policy',
            centerStage: centerStage,
            rules: rules,
            totalHits: totalHits,
            dropHits: dropHits,
            version: _version,
          ),
        ),
      ],
    );
  }
}
