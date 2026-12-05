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
  Json? _publishedPolicy;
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
  int _validForHours = 168;
  bool _busy = false;
  bool _dirty = false;
  Object? _error;

  @override
  void initState() {
    super.initState();
    _draftVersion = widget.identity.version;
    _working = deepCloneJson(_initialPolicy());
    if (_draftVersion > 0) _publishedPolicy = deepCloneJson(_working);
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
      _pendingRequests = 0;
      _replaceDraft(_initialPolicy(), widget.identity.version);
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

  Json _initialPolicy() =>
      widget.initialPolicy ??
      (widget.driver == null
          ? readTrustedPolicyFile(widget.identity.directory)
          : null) ??
      _emptyPolicy();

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
    _publishedPolicy = version > 0 ? deepCloneJson(policy) : null;
    _rawJson.text = prettyJson(_working);
    _syncControllers();
    _draftVersion = version;
    _dirty = false;
  }

  Future<void> _reloadFromSource() async {
    if (_dirty && !await confirm(context, 'Discard unsaved changes?')) return;
    if (!mounted || _busy) return;
    await _refreshSignerMetadata(discardDraft: true);
  }

  void _mutatePolicy(void Function(Json policy) fn) {
    setState(() {
      fn(_working);
      _rawJson.text = prettyJson(_working);
      _dirty = true;
      _error = null;
    });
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
      if (publish != null) {
        await publish(source);
      } else {
        if (node case final TrustedNodeValidityDriver signer) {
          await signer.apply(
            source,
            expectedVersion: version,
            validForHours: _validForHours,
          );
        } else {
          await node!.apply(source, expectedVersion: version);
        }
      }
      if (!mounted) return;
      setState(() {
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
      if (widget.onRenewOverride != null) {
        await widget.onRenewOverride!();
      } else if (node case final TrustedNodeValidityDriver signer) {
        await signer.renew(validForHours: _validForHours);
      } else {
        await node!.renew();
      }
      if (!mounted) return;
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
    final allowCount = rules.where((r) {
      final a = '${r['action'] ?? 'accept'}'.trim().toLowerCase();
      return a != 'drop' && a != 'deny';
    }).length;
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
    final statusLabel = tr(
      context,
      leaseExpired ? 'Expired' : (version > 0 ? 'Signed' : 'Paired'),
    );
    final statusTone = leaseExpired ? PillTone.danger : PillTone.ok;
    final screen = MediaQuery.sizeOf(context);
    final showKpis = screen.width >= 720 && screen.height >= 620;

    final hasTrust = _trustJson != null && _trustJson!.trim().isNotEmpty;
    final publicKey = widget.identity.publicKey;
    final membersTabLabel = _pendingRequests > 0
        ? '${tr(context, 'Members & routes')} (${members.length} · $_pendingRequests ${tr(context, 'Pending')})'
        : '${tr(context, 'Members & routes')} (${members.length})';
    const tabRadius = BorderRadius.all(Radius.circular(999));

    final centerStage = Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Card(
          clipBehavior: Clip.antiAlias,
          shape: _tabs.index == 0
              ? RoundedRectangleBorder(
                  borderRadius: const BorderRadius.vertical(
                    top: Radius.circular(14),
                  ),
                  side: BorderSide(color: p.border),
                )
              : null,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Padding(
                padding: const EdgeInsets.symmetric(
                  horizontal: 14,
                  vertical: 6,
                ),
                child: Align(
                  alignment: AlignmentDirectional.centerStart,
                  child: Material(
                    shape: StadiumBorder(side: BorderSide(color: p.border)),
                    color: p.cardSubtle,
                    clipBehavior: Clip.antiAlias,
                    child: Padding(
                      padding: const EdgeInsets.all(2),
                      child: TabBar(
                        controller: _tabs,
                        isScrollable: true,
                        tabAlignment: TabAlignment.start,
                        dividerColor: Colors.transparent,
                        dividerHeight: 0,
                        labelColor: p.ink,
                        unselectedLabelColor: Color.lerp(p.ink, p.muted, .72),
                        indicatorSize: TabBarIndicatorSize.tab,
                        indicator: BoxDecoration(
                          color: p.teal.withValues(alpha: .17),
                          borderRadius: tabRadius,
                        ),
                        splashBorderRadius: tabRadius,
                        overlayColor: WidgetStateProperty.resolveWith((states) {
                          if (states.contains(WidgetState.focused)) {
                            return p.teal.withValues(alpha: .28);
                          }
                          if (states.contains(WidgetState.pressed)) {
                            return p.teal.withValues(alpha: .12);
                          }
                          if (states.contains(WidgetState.hovered)) {
                            return p.ink.withValues(alpha: .06);
                          }
                          return Colors.transparent;
                        }),
                        labelPadding: const EdgeInsets.symmetric(
                          horizontal: 12,
                        ),
                        tabs: [
                          Tab(
                            height: 32,
                            text:
                                '${tr(context, 'ACL rules')} (${rules.length})',
                          ),
                          Tab(height: 32, text: membersTabLabel),
                          Tab(height: 32, text: tr(context, 'Enrollment')),
                          Tab(height: 32, text: tr(context, 'DNS & STUN')),
                          Tab(height: 32, text: tr(context, 'Policy source')),
                        ],
                      ),
                    ),
                  ),
                ),
              ),
              const Divider(height: 1),
              ColoredBox(
                color: p.cardSubtle,
                child: Padding(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 14,
                    vertical: 7,
                  ),
                  child: Wrap(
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
                          if (!showKpis)
                            CockpitStatusPill(
                              label: statusLabel,
                              tone: statusTone,
                              dot: true,
                              compact: true,
                            ),
                          Tooltip(
                            message: publicKey ?? tr(context, 'Network owner'),
                            child: Text(
                              publicKey == null || publicKey.isEmpty
                                  ? tr(context, 'Network owner')
                                  : '${tr(context, 'Signing public key')}: '
                                        '${publicKey.length > 18 ? '${publicKey.substring(0, 18)}…' : publicKey}',
                              style: Theme.of(context).textTheme.bodySmall
                                  ?.copyWith(color: p.muted),
                            ),
                          ),
                          if (expiresAt != null && !leaseExpired)
                            CockpitStatusPill(
                              label:
                                  '${tr(context, 'Expires')}: ${localTimestamp(context, expiresAt.toIso8601String()) ?? ''}',
                              tone: leaseExpiringSoon
                                  ? PillTone.warn
                                  : PillTone.info,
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
                          if (node is TrustedNodeValidityDriver &&
                              (widget.onPublishOverride == null ||
                                  widget.onRenewOverride == null))
                            SizedBox(
                              width: 128,
                              child: DropdownButtonFormField<int>(
                                initialValue: _validForHours,
                                isDense: true,
                                isExpanded: true,
                                decoration: InputDecoration(
                                  isDense: true,
                                  labelText: tr(context, 'Signature validity'),
                                  contentPadding: const EdgeInsets.symmetric(
                                    horizontal: 9,
                                    vertical: 5,
                                  ),
                                ),
                                items: [
                                  for (final (hours, label) in [
                                    (24, '24h'),
                                    (168, '7d'),
                                    (720, '30d'),
                                  ])
                                    DropdownMenuItem(
                                      value: hours,
                                      child: Text(label),
                                    ),
                                ],
                                onChanged: _busy
                                    ? null
                                    : (value) => setState(
                                        () => _validForHours = value ?? 168,
                                      ),
                              ),
                            ),
                          if (hasTrust)
                            TextButton(
                              onPressed: () async {
                                await Clipboard.setData(
                                  ClipboardData(text: _trustJson!),
                                );
                                if (context.mounted) {
                                  showNotice(context, 'Copied trust.json');
                                }
                              },
                              style: compactCockpitButtonStyle(context),
                              child: Text(tr(context, 'Copy trust.json')),
                            ),
                          if (hasTrust && supportsLocalDaemon)
                            TextButton(
                              onPressed: _exportTrustFile,
                              style: compactCockpitButtonStyle(context),
                              child: Text(tr(context, 'Save trust.json')),
                            ),
                          TextButton(
                            onPressed: canRenew && (!_dirty || leaseExpired)
                                ? _renew
                                : null,
                            style: compactCockpitButtonStyle(context),
                            child: Text(tr(context, 'Renew authorization')),
                          ),
                          TextButton(
                            onPressed: _busy ? null : _reloadFromSource,
                            style: compactCockpitButtonStyle(context).copyWith(
                              foregroundColor: _dirty
                                  ? WidgetStatePropertyAll(p.danger)
                                  : null,
                            ),
                            child: Text(
                              tr(context, _dirty ? 'Discard draft' : 'Reload'),
                            ),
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
                ),
              ),
            ],
          ),
        ),
        if (_tabs.index != 0) const SizedBox(height: 12),
        Expanded(
          child: TabBarView(
            controller: _tabs,
            children: [
              StudioAclTab(
                rules: rules,
                groups: groups,
                hosts: hosts,
                members: members,
                policy: _working,
                basePolicy: _publishedPolicy,
                compactWorkbench: true,
                query: _aclQuery,
                onQueryChanged: (v) => setState(() => _aclQuery = v),
                mutatePolicy: _mutatePolicy,
              ),
              StudioMembersTab(
                readDraft: () => _working,
                mutatePolicy: _mutatePolicy,
                confirmRevocation: true,
                compactWorkbench: true,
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
              StudioDnsStunTab(
                magicDns: dns['enableMagicDNS'] == true,
                autoIPv6: _working['autoIPv6'] == true,
                dnsDomain: _dnsDomain,
                dnsServers: _dnsServers,
                stunPrimary: _stunPrimary,
                stunSecondary: _stunSecondary,
                mutatePolicy: _mutatePolicy,
                signedSource: true,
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
                          if (version > 0)
                            SelectableText(
                              '${tr(context, 'Signed version')}: $version',
                              style: Theme.of(context).textTheme.bodySmall,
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

    return LayoutBuilder(
      builder: (context, box) => Padding(
        padding: EdgeInsets.symmetric(
          horizontal: box.maxWidth >= 800 ? nodeWorkbenchGutter : 14,
        ),
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: nodeWorkbenchWidth),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                if (_busy) const LinearProgressIndicator(),
                Padding(
                  padding: const EdgeInsets.only(top: 16, bottom: 12),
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
                              label: Text(
                                tr(context, 'Connect signing center'),
                              ),
                            ),
                          ],
                        ),
                      if (showKpis)
                        PolicyTopKpisBar(
                          dense: true,
                          statusLabel: statusLabel,
                          statusSubtitle: tr(context, 'Network owner'),
                          statusTone: statusTone,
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
                Expanded(child: centerStage),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
