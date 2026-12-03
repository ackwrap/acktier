import 'dart:async';
import 'dart:io';

import 'package:file_selector/file_selector.dart';
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import '../services/desktop.dart';
import '../services/local_node.dart';
import '../services/managed.dart';
import '../services/trusted_backend.dart';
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
    this.executable = '',
    this.centerUrl,
    this.driver,
    this.status,
    this.initialPolicy,
    this.onPublishOverride,
    this.onRenewOverride,
    this.onConnectCenter,
    this.onPolicyPublished,
    this.visible = true,
  });

  final TrustedNodeIdentity identity;
  final String executable;
  final String? centerUrl;
  final TrustedNodeDriver? driver;
  final Json? status;
  final Json? initialPolicy;
  final Future<String> Function(String source)? onPublishOverride;
  final Future<String> Function()? onRenewOverride;
  final VoidCallback? onConnectCenter;
  final VoidCallback? onPolicyPublished;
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
  late int _draftVersion;
  int? _activeVersion;
  int _metadataRequest = 0;
  late final TextEditingController _rawJson;
  final _dnsDomain = TextEditingController();
  final _dnsServers = TextEditingController();
  final _stunPrimary = TextEditingController();
  final _stunSecondary = TextEditingController();

  DateTime? _expiresAt;
  String? _trustJson;
  int _pendingRequests = 0;
  Timer? _pendingPoll;

  String _aclQuery = '';
  bool _busy = false;
  bool _dirty = false;
  Object? _error;
  String? _lastOutput;

  @override
  void initState() {
    super.initState();
    _draftVersion = widget.identity.version;
    final loaded =
        widget.initialPolicy ??
        readTrustedPolicyFile(widget.identity.directory) ??
        _emptyPolicy();
    _working = deepCloneJson(loaded);
    _rawJson = TextEditingController(text: prettyJson(_working));
    _syncControllers();
    if (widget.visible) unawaited(_refreshSignerMetadata());
    _syncPendingPolling();
  }

  @override
  void didUpdateWidget(covariant TrustedAclStudio oldWidget) {
    super.didUpdateWidget(oldWidget);
    final signerChanged =
        oldWidget.identity.directory != widget.identity.directory ||
        oldWidget.identity.publicKey != widget.identity.publicKey;
    final connectionChanged =
        signerChanged ||
        oldWidget.centerUrl != widget.centerUrl ||
        oldWidget.executable != widget.executable;
    if (signerChanged) {
      _metadataRequest++;
      _activeVersion = null;
      _expiresAt = null;
      _trustJson = null;
      _error = null;
      _lastOutput = null;
      _pendingRequests = 0;
      _replaceDraft(
        widget.initialPolicy ??
            readTrustedPolicyFile(widget.identity.directory) ??
            _emptyPolicy(),
        widget.identity.version,
      );
    }
    if (widget.visible &&
        (!oldWidget.visible ||
            connectionChanged ||
            oldWidget.identity.version != widget.identity.version)) {
      unawaited(_refreshSignerMetadata());
    }
    if (oldWidget.visible != widget.visible ||
        connectionChanged ||
        oldWidget.driver?.center != widget.driver?.center ||
        oldWidget.driver?.directory != widget.driver?.directory) {
      _syncPendingPolling();
    }
  }

  @override
  void dispose() {
    _pendingPoll?.cancel();
    _tabs.dispose();
    _rawJson.dispose();
    _dnsDomain.dispose();
    _dnsServers.dispose();
    _stunPrimary.dispose();
    _stunSecondary.dispose();
    super.dispose();
  }

  TrustedNodeDriver? get _node {
    if (widget.driver != null) return widget.driver;
    final server = widget.centerUrl;
    if (server == null || widget.executable.trim().isEmpty) return null;
    try {
      return TrustedNode(
        DesktopDaemon(widget.executable),
        centerOrigin(server),
        widget.identity.directory,
      );
    } on AppFailure {
      return null;
    }
  }

  void _syncPendingPolling() {
    _pendingPoll?.cancel();
    if (!widget.visible || _node == null) return;
    unawaited(_pollPendingCount());
    _pendingPoll = Timer.periodic(const Duration(seconds: 8), (_) {
      if (mounted && widget.visible && !_busy) unawaited(_pollPendingCount());
    });
  }

  Future<void> _pollPendingCount() async {
    final node = _node;
    if (node == null) return;
    try {
      final list = await node.list('requests');
      if (!mounted) return;
      final staged = {
        for (final m in readPolicyMembers(_working)) m['nodeKey'],
      };
      final count = list.where((r) => !staged.contains(r['nodeKey'])).length;
      if (_pendingRequests != count) {
        setState(() => _pendingRequests = count);
      }
    } on Object {
      // Quietly ignore transient background request polling failures.
    }
  }

  Future<void> _refreshSignerMetadata({bool discardDraft = false}) async {
    final request = ++_metadataRequest;
    final originalSource = _rawJson.text;
    try {
      final driver = _node;
      final snap = driver != null
          ? await driver.inspect()
          : supportsLocalDaemon
          ? inspectTrustedFilesOnDisk(widget.identity.directory)
          : null;
      if (!mounted || request != _metadataRequest) return;
      final policy = snap?.policy ?? widget.initialPolicy;
      final version = snap?.policy == null
          ? widget.identity.version
          : snap!.version;
      setState(() {
        if (snap != null) {
          if (snap.version > 0) _activeVersion = snap.version;
          _expiresAt = snap.expiresAt;
          _trustJson = snap.trustJson;
        }
        final canReplace =
            !_dirty || (discardDraft && _rawJson.text == originalSource);
        if (canReplace && policy != null && version >= _draftVersion) {
          _replaceDraft(policy, version);
          if (discardDraft) _error = null;
        } else if (discardDraft && policy == null) {
          _error = const AppFailure('invalid_policy');
        }
      });
    } catch (error) {
      if (mounted && request == _metadataRequest && discardDraft) {
        setState(() => _error = error);
      }
    }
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

  void _replaceDraft(Json policy, int version) {
    _working = deepCloneJson(policy);
    _rawJson.text = prettyJson(_working);
    _syncControllers();
    _draftVersion = version;
    _dirty = false;
  }

  Future<void> _reloadFromSource() =>
      _refreshSignerMetadata(discardDraft: true);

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

  Future<void> _exportTrustFile() async {
    final trust = _trustJson;
    if (trust == null || trust.trim().isEmpty) return;
    if (!supportsLocalDaemon) {
      await Clipboard.setData(ClipboardData(text: trust));
      if (mounted) showNotice(context, 'Copied trust.json');
      return;
    }
    try {
      final location = await getSaveLocation(
        suggestedName: 'trust.json',
        acceptedTypeGroups: const [
          XTypeGroup(label: 'JSON', extensions: ['json']),
        ],
      );
      if (location == null || !mounted) return;
      await File(location.path).writeAsString('$trust\n', flush: true);
      if (mounted) showNotice(context, 'Saved');
    } on Object {
      if (mounted) showNotice(context, 'Could not save trust.json');
    }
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

  Future<void> _publish({bool skipConfirm = false}) async {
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
    if (!skipConfirm &&
        !await confirm(
          context,
          'Publish network policy',
          detail: 'Replace active policy with this complete policy?',
        )) {
      return;
    }
    if (!mounted || _busy) return;
    final source = _rawJson.text;
    final version = _draftVersion;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final out = publish != null
          ? await publish(source)
          : await node!.apply(source, expectedVersion: version);
      if (!mounted) return;
      setState(() {
        _lastOutput = out.trim();
        _dirty = _rawJson.text != source;
      });
      await _refreshSignerMetadata();
      unawaited(_pollPendingCount());
      widget.onPolicyPublished?.call();
      if (mounted) showNotice(context, 'Published');
    } catch (error) {
      if (mounted) setState(() => _error = error);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _approveDevice(TrustedNodeDriver node, Json request) async {
    if (_busy) return;
    final approval = await confirmTrustedDevice(
      context,
      request,
      canPublishNow: !_dirty,
    );
    if (!mounted || _busy || approval == null) return;
    final publishNow = approval.publishNow && !_dirty;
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
    var stagedOk = false;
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
      stagedOk = true;
      if (!publishNow && mounted) {
        showNotice(
          context,
          'Device added to draft. Publish to approve access.',
        );
      }
    } catch (error) {
      if (mounted) setState(() => _error = error);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
    if (stagedOk && publishNow && mounted) {
      await _publish(skipConfirm: true);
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
          : await node!.renew();
      if (!mounted) return;
      setState(() => _lastOutput = out.trim());
      await _refreshSignerMetadata();
      widget.onPolicyPublished?.call();
      if (mounted) showNotice(context, 'Authorization renewed');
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
    final version = _activeVersion ?? _draftVersion;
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

    final now = DateTime.now();
    final expiresAt = _expiresAt;
    final leaseRemaining = expiresAt?.difference(now);
    final leaseExpired = leaseRemaining != null && leaseRemaining.isNegative;
    final leaseExpiringSoon =
        leaseRemaining != null &&
        !leaseExpired &&
        leaseRemaining < const Duration(hours: 48);

    final hasTrust = _trustJson != null && _trustJson!.trim().isNotEmpty;
    final membersTabLabel = _pendingRequests > 0
        ? '${tr(context, 'Members & routes')} (${members.length} · $_pendingRequests ${tr(context, 'Pending')})'
        : '${tr(context, 'Members & routes')} (${members.length})';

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
                    Tab(text: membersTabLabel),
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
                      runSpacing: 6,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: [
                        CockpitStatusPill(
                          label: version > 0
                              ? 'v$version'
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
                        if (expiresAt != null)
                          CockpitStatusPill(
                            label: leaseExpired
                                ? tr(context, 'Authorization expired')
                                : '${tr(context, 'Expires')}: ${localTimestamp(context, expiresAt.toIso8601String()) ?? ''}',
                            tone: leaseExpired
                                ? PillTone.danger
                                : (leaseExpiringSoon
                                      ? PillTone.warn
                                      : PillTone.info),
                            compact: true,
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
                        if (hasTrust)
                          OutlinedButton.icon(
                            onPressed: () async {
                              await Clipboard.setData(
                                ClipboardData(text: _trustJson!),
                              );
                              if (context.mounted) {
                                showNotice(context, 'Copied trust.json');
                              }
                            },
                            style: compactCockpitButtonStyle(context),
                            icon: const Icon(Icons.copy_rounded, size: 15),
                            label: Text(tr(context, 'Copy trust.json')),
                          ),
                        if (hasTrust && supportsLocalDaemon)
                          OutlinedButton.icon(
                            onPressed: _exportTrustFile,
                            style: compactCockpitButtonStyle(context),
                            icon: const Icon(Icons.download_rounded, size: 15),
                            label: Text(tr(context, 'Save trust.json')),
                          ),
                        OutlinedButton.icon(
                          onPressed: _busy ? null : _reloadFromSource,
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
                        version: version,
                        active: widget.visible && _tabs.index == 1,
                        stagedKeys: {
                          for (final member in members) member['nodeKey'],
                        },
                        onPendingCountChanged: (count) {
                          if (mounted && _pendingRequests != count) {
                            setState(() => _pendingRequests = count);
                          }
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
                  trustJson: _trustJson,
                  onExportTrust: supportsLocalDaemon ? _exportTrustFile : null,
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
                  if (_dirty && version > _draftVersion)
                    StudioBannerNote(
                      tone: PillTone.warn,
                      text: tr(
                        context,
                        'The active policy has changed. Reload it before publishing this draft.',
                      ),
                    ),
                  if (leaseExpired || leaseExpiringSoon)
                    StudioBannerNote(
                      tone: leaseExpired ? PillTone.danger : PillTone.warn,
                      text: tr(
                        context,
                        leaseExpired
                            ? 'Signed network authorization has expired. Renew authorization to restore mesh connectivity.'
                            : 'Signed network authorization expires within 48 hours. Renew authorization to keep peers connected.',
                      ),
                    ),
                  if (_pendingRequests > 0 && _tabs.index != 1)
                    InkWell(
                      borderRadius: BorderRadius.circular(10),
                      onTap: () => _tabs.animateTo(1),
                      child: StudioBannerNote(
                        tone: PillTone.info,
                        text:
                            '$_pendingRequests · ${tr(context, 'Pending device enrollment requests')} — ${tr(context, 'Approve device')}',
                      ),
                    ),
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
                  if (MediaQuery.sizeOf(context).width >= 720 &&
                      MediaQuery.sizeOf(context).height >= 620)
                    PolicyTopKpisBar(
                      statusLabel: version > 0
                          ? 'v$version'
                          : tr(context, 'Paired'),
                      statusSubtitle: tr(context, 'Network owner'),
                      statusTone: leaseExpired ? PillTone.danger : PillTone.ok,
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
                label: _pendingRequests > 0
                    ? '${tr(context, 'Members & routes')} ($_pendingRequests)'
                    : tr(context, 'Members & routes'),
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
            version: version,
          ),
        ),
      ],
    );
  }
}
