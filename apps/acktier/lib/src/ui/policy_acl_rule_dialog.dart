import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import 'cockpit_widgets.dart';
import 'policy_acl_helpers.dart';
import 'policy_acl_rule_widgets.dart';
import 'policy_acl_visibility.dart';
import 'shared.dart';
import 'theme.dart';

Future<Json?> showAclRuleDialog(
  BuildContext context, {
  bool showExitInfo = true,
  Json? existing,
  int? editIndex,
  List<Json> members = const [],
  Map<String, List<String>> groups = const {},
  Map<String, String> hosts = const {},
  Json? overlay,
  @Deprecated('Use members/groups/hosts instead')
  List<String> suggestions = const [],
}) => showDialog<Json>(
  context: context,
  builder: (_) => _AclRuleDialog(
    showExitInfo: showExitInfo,
    existing: existing,
    editIndex: editIndex,
    members: members,
    groups: groups,
    hosts: hosts,
    overlay: overlay,
  ),
);

class _AclRuleDialog extends StatefulWidget {
  const _AclRuleDialog({
    required this.showExitInfo,
    this.existing,
    this.editIndex,
    required this.members,
    required this.groups,
    required this.hosts,
    this.overlay,
  });

  final bool showExitInfo;
  final Json? existing;
  final int? editIndex;
  final List<Json> members;
  final Map<String, List<String>> groups;
  final Map<String, String> hosts;
  final Json? overlay;

  @override
  State<_AclRuleDialog> createState() => _AclRuleDialogState();
}

class _AclRuleDialogState extends State<_AclRuleDialog> {
  late String _action;
  late String _proto;
  late List<String> _src;
  late List<String> _dst;

  final _srcSearch = TextEditingController();
  final _dstSearch = TextEditingController();
  final _customSrc = TextEditingController();
  final _dstPorts = TextEditingController(text: '*');
  final _customDst = TextEditingController();

  int? _editingDstIdx;
  String _editingDstTarget = '';
  String _portInputError = '';
  String _initialProto = '';
  List<String> _initialDst = const [];
  bool _showValidation = false;

  @override
  void initState() {
    super.initState();
    final rawAction = '${widget.existing?['action'] ?? 'accept'}'
        .trim()
        .toLowerCase();
    _action = (rawAction == 'deny' || rawAction == 'drop') ? 'drop' : 'accept';
    final rawProto = widget.existing != null
        ? '${widget.existing?['proto'] ?? '*'}'.trim().toLowerCase()
        : 'tcp';
    _proto = (rawProto.isEmpty || rawProto == 'any') ? '*' : rawProto;
    _src = (widget.existing?['src'] as List? ?? const [])
        .map((e) => '$e')
        .toList();
    _dst = (widget.existing?['dst'] as List? ?? const [])
        .map((e) => '$e')
        .toList();
    if (widget.existing != null) {
      _initialProto = _proto;
      _initialDst = List<String>.from(_dst);
    }
    if (widget.existing != null && _validate().isNotEmpty) {
      _showValidation = true;
    }
  }

  @override
  void dispose() {
    _srcSearch.dispose();
    _dstSearch.dispose();
    _customSrc.dispose();
    _dstPorts.dispose();
    _customDst.dispose();
    super.dispose();
  }

  bool get _portDisabled => !usesBusinessPorts(_proto);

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

  List<({Json member, String selector})> get _memberCandidates => [
    for (final m in widget.members)
      if (memberSelector(m).isNotEmpty)
        (member: m, selector: memberSelector(m)),
  ];

  int get _totalCandidateCount =>
      _memberCandidates.length +
      _allGroups.length +
      _allTags.length +
      widget.hosts.length;

  bool _matches(String query, List<String> parts) {
    final q = query.trim().toLowerCase();
    if (q.isEmpty) return true;
    return parts.join(' ').toLowerCase().contains(q);
  }

  String _formatToken(String token, BuildContext context) => formatAclToken(
    token,
    members: widget.members,
    groups: widget.groups,
    internetLabel: tr(context, 'Internet'),
  );

  List<String> get _effectiveDst {
    if (!_portDisabled) return _dst;
    final keepOriginal = _initialProto.isNotEmpty && _proto == _initialProto;
    return [
      for (final d in _dst)
        if (keepOriginal && _initialDst.contains(d))
          d
        else
          formatDstToken(
            splitAclTarget(d).target.isEmpty ? d : splitAclTarget(d).target,
            '*',
            _proto,
          ),
    ];
  }

  List<String> _validate() {
    final errs = validateAclRule(
      {'action': _action, 'proto': _proto, 'src': _src, 'dst': _effectiveDst},
      hosts: widget.hosts,
      groups: widget.groups,
    );
    if (!_portDisabled &&
        _editingDstIdx != null &&
        _portInputError.isNotEmpty &&
        !errs.contains(_portInputError)) {
      errs.add(_portInputError);
    }
    return errs;
  }

  String _effectivePort() => _portDisabled
      ? '*'
      : (_dstPorts.text.trim().isEmpty ? '*' : _dstPorts.text.trim());

  void _clearPortEdit() {
    _editingDstIdx = null;
    _editingDstTarget = '';
    _portInputError = '';
  }

  void _setProto(String proto) {
    setState(() {
      _proto = proto;
      if (!usesBusinessPorts(proto)) {
        _clearPortEdit();
      }
    });
  }

  void _toggleSrc(String sel) {
    setState(() {
      if (_src.contains(sel)) {
        _src.remove(sel);
      } else {
        _src.add(sel);
      }
    });
  }

  void _toggleMemberSrc(Json member, String sel) {
    setState(() {
      final active = _src.any((s) => memberMatchesSelector(member, s));
      if (active) {
        _src.removeWhere((s) => memberMatchesSelector(member, s));
      } else {
        _src.add(sel);
      }
    });
  }

  void _addCustomSrc() {
    final raw = _customSrc.text.trim();
    if (raw.isEmpty) return;
    if (!widget.showExitInfo && splitCsvTokens(raw).any(isExitSelector)) {
      showNotice(context, 'Use a member or subnet.');
      return;
    }
    setState(() {
      for (final part in splitCsvTokens(raw)) {
        if (!_src.contains(part)) _src.add(part);
      }
      _customSrc.clear();
    });
  }

  void _toggleDst(String sel) {
    final tok = formatDstToken(sel, _effectivePort(), _proto);
    setState(() {
      _clearPortEdit();
      if (_dst.contains(tok)) {
        _dst.remove(tok);
      } else {
        _dst.add(tok);
      }
    });
  }

  void _toggleMemberDst(Json member, String sel) {
    final port = _effectivePort();
    setState(() {
      _clearPortEdit();
      final active = _dst.any((d) {
        final p = splitAclTarget(d);
        return memberMatchesSelector(member, p.target) &&
            (p.port.isEmpty ? '*' : p.port) == port;
      });
      if (active) {
        _dst.removeWhere((d) {
          final p = splitAclTarget(d);
          return memberMatchesSelector(member, p.target) &&
              (p.port.isEmpty ? '*' : p.port) == port;
        });
      } else {
        _dst.add(formatDstToken(sel, port, _proto));
      }
    });
  }

  void _selectDstForPortEdit(int idx) {
    if (_portDisabled) return;
    setState(() {
      if (_editingDstIdx == idx) {
        _clearPortEdit();
        return;
      }
      final parsed = splitAclTarget(_dst[idx]);
      _editingDstIdx = idx;
      _editingDstTarget = parsed.target;
      _dstPorts.text = parsed.port.isEmpty ? '*' : parsed.port;
      _portInputError = '';
    });
  }

  void _removeDst(int idx) {
    setState(() {
      _dst.removeAt(idx);
      if (_editingDstIdx == idx) {
        _clearPortEdit();
      } else if (_editingDstIdx != null && _editingDstIdx! > idx) {
        _editingDstIdx = _editingDstIdx! - 1;
      }
    });
  }

  void _applyPortValue(String nextPort) {
    setState(() {
      if (_dstPorts.text != nextPort) _dstPorts.text = nextPort;
      final trimmed = nextPort.trim();
      final valid = trimmed.isEmpty || validBusinessPorts(trimmed);
      _portInputError = valid ? '' : 'Invalid port "$trimmed"';
      if (_editingDstIdx != null &&
          _editingDstIdx! >= 0 &&
          _editingDstIdx! < _dst.length &&
          _editingDstTarget.isNotEmpty &&
          !_portDisabled &&
          valid) {
        _dst[_editingDstIdx!] = formatDstToken(
          _editingDstTarget,
          trimmed.isEmpty ? '*' : trimmed,
          _proto,
        );
      }
    });
  }

  void _addCustomDst() {
    final raw = _customDst.text.trim();
    if (raw.isEmpty) return;
    final tok = parseCustomDstInput(raw, _effectivePort(), _proto);
    if (!widget.showExitInfo && isExitSelector(tok)) {
      showNotice(context, 'Use a member or subnet.');
      return;
    }
    setState(() {
      if (tok.isNotEmpty && !_dst.contains(tok)) _dst.add(tok);
      _customDst.clear();
      _clearPortEdit();
    });
  }

  void _fillPreset(String kind) {
    setState(() {
      _clearPortEdit();
      _initialProto = '';
      _initialDst = const [];
      switch (kind) {
        case 'exit-internet':
          _action = 'accept';
          _proto = '*';
          _src = ['*'];
          _dst = ['autogroup:internet:*'];
          _dstPorts.text = '*';
        case 'ops-ssh':
          _action = 'accept';
          _proto = 'tcp';
          final caller = _allGroups.isNotEmpty
              ? _allGroups.first
              : (_allTags.isNotEmpty ? _allTags.first : '*');
          final target = _allTags.contains('tag:gateway') ? 'tag:gateway' : '*';
          _src = [caller];
          _dst = ['$target:22,443'];
          _dstPorts.text = '22,443';
        case 'block-risky':
          _action = 'drop';
          _proto = 'tcp';
          _src = ['*'];
          _dst = ['*:445,3389'];
          _dstPorts.text = '445,3389';
        case 'mesh-all':
          _action = 'accept';
          _proto = '*';
          _src = [overlaySelector];
          _dst = ['$overlaySelector:*'];
          _dstPorts.text = '*';
      }
    });
  }

  void _submit() {
    final errs = _validate();
    if (errs.isNotEmpty) {
      setState(() => _showValidation = true);
      return;
    }
    Navigator.pop(context, <String, dynamic>{
      'action': _action,
      'proto': _proto,
      'src': List<String>.from(_src),
      'dst': List<String>.from(_effectiveDst),
    });
  }

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final errors = _validate();
    final effectiveDst = _effectiveDst;
    final fakePolicy = <String, dynamic>{
      'overlay': widget.overlay,
      'members': widget.members,
      'acl': {'groups': widget.groups, 'hosts': widget.hosts},
    };
    final reach = computeRuleReach({
      'src': _src,
      'dst': effectiveDst,
    }, fakePolicy);
    final isKnownProto = const {'*', 'tcp', 'udp', 'icmp'}.contains(_proto);
    final idxLabel = widget.editIndex != null
        ? ' #${widget.editIndex! + 1}'
        : '';

    return AlertDialog(
      title: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        spacing: 8,
        children: [
          Text(
            widget.existing == null
                ? tr(context, 'Add ACL rule')
                : '${tr(context, 'Edit ACL rule')}$idxLabel',
          ),
          Wrap(
            spacing: 6,
            runSpacing: 6,
            children: [
              if (widget.showExitInfo)
                AclPresetPill(
                  label: tr(context, 'Allow exit internet'),
                  onTap: () => _fillPreset('exit-internet'),
                ),
              AclPresetPill(
                label: tr(context, 'Ops SSH/HTTPS'),
                onTap: () => _fillPreset('ops-ssh'),
              ),
              AclPresetPill(
                label: tr(context, 'Block SMB/RDP'),
                onTap: () => _fillPreset('block-risky'),
              ),
              AclPresetPill(
                label: tr(context, 'Allow full mesh'),
                onTap: () => _fillPreset('mesh-all'),
              ),
            ],
          ),
        ],
      ),
      scrollable: true,
      content: SizedBox(
        width: 640,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          mainAxisSize: MainAxisSize.min,
          spacing: 12,
          children: [
            AclRulePreviewCard(
              action: _action,
              proto: _proto,
              srcText: _src.isEmpty
                  ? tr(context, 'None selected')
                  : _src.map((s) => _formatToken(s, context)).join(', '),
              dstText: effectiveDst.isEmpty
                  ? tr(context, 'None selected')
                  : effectiveDst
                        .map((d) => _formatToken(d, context))
                        .join(', '),
              reach: reach,
            ),
            Builder(
              builder: (context) {
                final wide = MediaQuery.sizeOf(context).width >= 720;
                final actionField = Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  spacing: 6,
                  children: [
                    Text(
                      tr(context, 'Action'),
                      style: Theme.of(context).textTheme.labelMedium,
                    ),
                    SegmentedButton<String>(
                      segments: [
                        ButtonSegment(
                          value: 'accept',
                          icon: Icon(
                            Icons.check_circle_outline,
                            color: p.ok,
                            size: 16,
                          ),
                          label: Text(tr(context, 'Allow')),
                        ),
                        ButtonSegment(
                          value: 'drop',
                          icon: Icon(
                            Icons.block_rounded,
                            color: p.danger,
                            size: 16,
                          ),
                          label: Text(tr(context, 'Deny')),
                        ),
                      ],
                      selected: {_action},
                      onSelectionChanged: (v) =>
                          setState(() => _action = v.single),
                    ),
                  ],
                );
                final protoField = Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  spacing: 6,
                  children: [
                    Text(
                      tr(context, 'Protocol'),
                      style: Theme.of(context).textTheme.labelMedium,
                    ),
                    SegmentedButton<String>(
                      segments: [
                        const ButtonSegment(value: '*', label: Text('ANY')),
                        const ButtonSegment(value: 'tcp', label: Text('TCP')),
                        const ButtonSegment(value: 'udp', label: Text('UDP')),
                        const ButtonSegment(value: 'icmp', label: Text('ICMP')),
                        if (!isKnownProto)
                          ButtonSegment(
                            value: _proto,
                            label: Text(_proto.toUpperCase()),
                          ),
                      ],
                      selected: {_proto},
                      onSelectionChanged: (v) => _setProto(v.single),
                    ),
                  ],
                );
                if (wide) {
                  return Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    spacing: 12,
                    children: [
                      Expanded(child: actionField),
                      Expanded(child: protoField),
                    ],
                  );
                }
                return Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  spacing: 10,
                  children: [actionField, protoField],
                );
              },
            ),
            const Divider(height: 1),
            _buildSrcSection(context, p),
            const Divider(height: 1),
            _buildDstSection(context, p),
            if (_showValidation && errors.isNotEmpty)
              Container(
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: p.danger.withValues(alpha: .10),
                  borderRadius: BorderRadius.circular(10),
                  border: Border.all(color: p.danger.withValues(alpha: .4)),
                ),
                child: Text(
                  errors.join(' · '),
                  style: Theme.of(context).textTheme.bodySmall
                      ?.copyWith(color: p.danger),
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
        FilledButton(onPressed: _submit, child: Text(tr(context, 'Save'))),
      ],
    );
  }

  Widget _buildSrcSection(BuildContext context, CockpitPalette p) {
    final q = _srcSearch.text;
    final members = _memberCandidates
        .where(
          (e) => _matches(q, [
            '${e.member['name'] ?? ''}',
            '${e.member['ipv4'] ?? ''}',
            e.selector,
          ]),
        )
        .toList();
    final groups = _allGroups.where((g) => _matches(q, [g])).toList();
    final tags = _allTags.where((t) => _matches(q, [t])).toList();
    final hosts = widget.hosts.entries
        .where((e) => _matches(q, [e.key, e.value]))
        .toList();

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: 8,
      children: [
        Row(
          children: [
            Expanded(
              child: Text(
                tr(context, 'Source (Src)'),
                style: Theme.of(context).textTheme.titleSmall,
              ),
            ),
            if (_totalCandidateCount > 6)
              SizedBox(
                width: 190,
                child: TextField(
                  controller: _srcSearch,
                  onChanged: (_) => setState(() {}),
                  decoration: InputDecoration(
                    isDense: true,
                    prefixIcon: const Icon(Icons.search_rounded, size: 16),
                    hintText: tr(context, 'Filter options…'),
                  ),
                ),
              ),
          ],
        ),
        if (_src.isEmpty)
          Text(
            tr(context, 'None selected'),
            style: Theme.of(context).textTheme.bodySmall
                ?.copyWith(color: p.muted),
          )
        else
          Wrap(
            spacing: 6,
            runSpacing: 6,
            children: [
              for (var i = 0; i < _src.length; i++)
                InputChip(
                  label: Text(_formatToken(_src[i], context)),
                  onDeleted: () => setState(() => _src.removeAt(i)),
                ),
            ],
          ),
        AclCategoryRow(
          label: tr(context, 'Quick select'),
          children: [
            FilterChip(
              label: Text('* (${tr(context, 'Any')})'),
              selected: _src.contains('*'),
              onSelected: (_) => _toggleSrc('*'),
            ),
          ],
        ),
        if (members.isNotEmpty)
          AclCategoryRow(
            label: tr(context, 'Members'),
            children: [
              for (final item in members)
                FilterChip(
                  label: Text(
                    item.member['ipv4'] != null &&
                            '${item.member['ipv4']}'.isNotEmpty
                        ? '${item.member['name']} · ${item.member['ipv4']}'
                        : '${item.member['name'] ?? item.selector}',
                  ),
                  selected: _src.any(
                    (s) => memberMatchesSelector(item.member, s),
                  ),
                  onSelected: (_) =>
                      _toggleMemberSrc(item.member, item.selector),
                ),
            ],
          ),
        if (groups.isNotEmpty)
          AclCategoryRow(
            label: tr(context, 'Groups'),
            children: [
              for (final g in groups)
                FilterChip(
                  label: Text(g),
                  selected: _src.contains(g),
                  onSelected: (_) => _toggleSrc(g),
                ),
            ],
          ),
        if (tags.isNotEmpty)
          AclCategoryRow(
            label: tr(context, 'Tags'),
            children: [
              for (final tg in tags)
                FilterChip(
                  label: Text(tg),
                  selected: _src.contains(tg),
                  onSelected: (_) => _toggleSrc(tg),
                ),
            ],
          ),
        if (hosts.isNotEmpty)
          AclCategoryRow(
            label: tr(context, 'Host aliases'),
            children: [
              for (final e in hosts)
                FilterChip(
                  label: Text('${e.key} · ${e.value}'),
                  selected: _src.contains(e.key),
                  onSelected: (_) => _toggleSrc(e.key),
                ),
            ],
          ),
        Row(
          spacing: 8,
          children: [
            Expanded(
              child: TextField(
                controller: _customSrc,
                decoration: InputDecoration(
                  isDense: true,
                  hintText: tr(context, 'Custom IP / CIDR / selector'),
                ),
                onSubmitted: (_) => _addCustomSrc(),
              ),
            ),
            OutlinedButton(
              onPressed: _addCustomSrc,
              child: Text(tr(context, 'Add')),
            ),
          ],
        ),
      ],
    );
  }

  Widget _buildDstSection(BuildContext context, CockpitPalette p) {
    final q = _dstSearch.text;
    final port = _effectivePort();
    final effectiveDst = _effectiveDst;
    final members = _memberCandidates
        .where(
          (e) => _matches(q, [
            '${e.member['name'] ?? ''}',
            '${e.member['ipv4'] ?? ''}',
            e.selector,
          ]),
        )
        .toList();
    final groups = _allGroups.where((g) => _matches(q, [g])).toList();
    final tags = _allTags.where((t) => _matches(q, [t])).toList();
    final hosts = widget.hosts.entries
        .where((e) => _matches(q, [e.key, e.value]))
        .toList();

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: 8,
      children: [
        Row(
          children: [
            Expanded(
              child: Text(
                tr(context, 'Destination (Dst)'),
                style: Theme.of(context).textTheme.titleSmall,
              ),
            ),
            if (_totalCandidateCount > 6)
              SizedBox(
                width: 190,
                child: TextField(
                  controller: _dstSearch,
                  onChanged: (_) => setState(() {}),
                  decoration: InputDecoration(
                    isDense: true,
                    prefixIcon: const Icon(Icons.search_rounded, size: 16),
                    hintText: tr(context, 'Filter options…'),
                  ),
                ),
              ),
          ],
        ),
        if (effectiveDst.isEmpty)
          Text(
            tr(context, 'None selected'),
            style: Theme.of(context).textTheme.bodySmall
                ?.copyWith(color: p.muted),
          )
        else
          Wrap(
            spacing: 6,
            runSpacing: 6,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              for (var i = 0; i < effectiveDst.length; i++)
                InputChip(
                  label: Text(_formatToken(effectiveDst[i], context)),
                  selected: _editingDstIdx == i,
                  tooltip: tr(
                    context,
                    'Click a destination chip to edit its port',
                  ),
                  onPressed: () => _selectDstForPortEdit(i),
                  onDeleted: () => _removeDst(i),
                ),
              if (_editingDstIdx != null &&
                  _editingDstIdx! >= 0 &&
                  _editingDstIdx! < effectiveDst.length)
                TextButton(
                  onPressed: () => setState(_clearPortEdit),
                  child: Text(
                    '${tr(context, 'Editing port for')}: ${_formatToken(effectiveDst[_editingDstIdx!], context)} · ${tr(context, 'Done')}',
                  ),
                ),
            ],
          ),
        Container(
          padding: const EdgeInsets.all(10),
          decoration: BoxDecoration(
            color: p.cardSubtle,
            borderRadius: BorderRadius.circular(10),
            border: Border.all(color: p.border),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            spacing: 8,
            children: [
              CockpitField(
                controller: _dstPorts,
                enabled: !_portDisabled,
                onChanged: _applyPortValue,
                label: tr(context, 'Destination ports'),
                hint: '*, 443, 80,443, 8000-8999',
                errorText: !_portDisabled && _portInputError.isNotEmpty
                    ? _portInputError
                    : null,
                helperText: _portDisabled
                    ? tr(context, 'ICMP rules always match wildcard port (*).')
                    : null,
              ),
              if (!_portDisabled)
                Wrap(
                  spacing: 6,
                  runSpacing: 6,
                  children: [
                    for (final pp in aclPortPresets)
                      ChoiceChip(
                        label: Text(pp.label),
                        selected: _dstPorts.text.trim() == pp.value,
                        onSelected: (_) => _applyPortValue(pp.value),
                      ),
                  ],
                ),
            ],
          ),
        ),
        AclCategoryRow(
          label: tr(context, 'Quick select'),
          children: [
            FilterChip(
              label: Text('* (${tr(context, 'Any')})'),
              selected: _dst.contains(formatDstToken('*', port, _proto)),
              onSelected: (_) => _toggleDst('*'),
            ),
            if (widget.showExitInfo)
              FilterChip(
                label: Text(
                  '${tr(context, 'Internet via exit')} · autogroup:internet',
                ),
                selected: _dst.contains(
                  formatDstToken('autogroup:internet', port, _proto),
                ),
                onSelected: (_) => _toggleDst('autogroup:internet'),
              ),
          ],
        ),
        if (members.isNotEmpty)
          AclCategoryRow(
            label: tr(context, 'Members'),
            children: [
              for (final item in members)
                FilterChip(
                  label: Text(
                    item.member['ipv4'] != null &&
                            '${item.member['ipv4']}'.isNotEmpty
                        ? '${item.member['name']} · ${item.member['ipv4']}'
                        : '${item.member['name'] ?? item.selector}',
                  ),
                  selected: _dst.any((d) {
                    final parsed = splitAclTarget(d);
                    return memberMatchesSelector(item.member, parsed.target) &&
                        (parsed.port.isEmpty ? '*' : parsed.port) == port;
                  }),
                  onSelected: (_) =>
                      _toggleMemberDst(item.member, item.selector),
                ),
            ],
          ),
        if (groups.isNotEmpty)
          AclCategoryRow(
            label: tr(context, 'Groups'),
            children: [
              for (final g in groups)
                FilterChip(
                  label: Text(g),
                  selected: _dst.contains(formatDstToken(g, port, _proto)),
                  onSelected: (_) => _toggleDst(g),
                ),
            ],
          ),
        if (tags.isNotEmpty)
          AclCategoryRow(
            label: tr(context, 'Tags'),
            children: [
              for (final tg in tags)
                FilterChip(
                  label: Text(tg),
                  selected: _dst.contains(formatDstToken(tg, port, _proto)),
                  onSelected: (_) => _toggleDst(tg),
                ),
            ],
          ),
        if (hosts.isNotEmpty)
          AclCategoryRow(
            label: tr(context, 'Host aliases'),
            children: [
              for (final e in hosts)
                FilterChip(
                  label: Text('${e.key} · ${e.value}'),
                  selected: _dst.contains(formatDstToken(e.key, port, _proto)),
                  onSelected: (_) => _toggleDst(e.key),
                ),
            ],
          ),
        Row(
          spacing: 8,
          children: [
            Expanded(
              child: TextField(
                controller: _customDst,
                decoration: InputDecoration(
                  isDense: true,
                  hintText: tr(context, 'Custom IP, CIDR, or IP:port'),
                ),
                onSubmitted: (_) => _addCustomDst(),
              ),
            ),
            OutlinedButton(
              onPressed: _addCustomDst,
              child: Text(tr(context, 'Add')),
            ),
          ],
        ),
      ],
    );
  }
}
