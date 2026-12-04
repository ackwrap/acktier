import '../services/center.dart';

export 'policy_acl_eval.dart';

const overlaySelector = 'autogroup:overlay';

class AclPortPreset {
  const AclPortPreset(this.label, this.value);

  final String label;
  final String value;
}

const aclPortPresets = <AclPortPreset>[
  AclPortPreset('* (All)', '*'),
  AclPortPreset('HTTPS 443', '443'),
  AclPortPreset('HTTP/S 80,443', '80,443'),
  AclPortPreset('SSH 22', '22'),
  AclPortPreset('SSH+HTTPS 22,443', '22,443'),
  AclPortPreset('DNS 53', '53'),
  AclPortPreset('SMB/RDP 445,3389', '445,3389'),
];

bool isIcmpProto(String proto) {
  final raw = proto.trim().toLowerCase();
  if (raw == 'icmpv6') return true;
  final p = aclProtocol(raw);
  return p == 'icmp' || p == '1' || p == '58';
}

String aclProtocol(String? raw) {
  final name = (raw ?? '').trim().toLowerCase();
  if (name.isEmpty || name == '*') return '*';
  if (const {'any', 'tcp', 'udp', 'icmp', 'gre'}.contains(name)) {
    return name == 'any' ? '*' : name;
  }
  final parsed = int.tryParse(name);
  if (parsed != null && parsed >= 0 && parsed <= 255) return '$parsed';
  return '';
}

bool usesBusinessPorts(String proto) {
  final p = aclProtocol(proto);
  return const {'tcp', 'udp', '*', '6', '17', '0'}.contains(p);
}

final _bareSelectorPrefix = RegExp(
  r'^(tag|group|node|id|nodekey|autogroup)$',
  caseSensitive: false,
);
final _hex64Re = RegExp(r'^(?:nodekey:|mkey:)?([0-9a-f]{64})$', caseSensitive: false);
final _zeroHexRe = RegExp(r'^nodekey:0+$', caseSensitive: false);
final _ipv4OrCidrRe = RegExp(r'^(\d{1,3}\.){3}\d{1,3}(/\d{1,2})?$');
final _nodeIdSelRe = RegExp(r'^(?:node|id):([1-9]\d*)$', caseSensitive: false);
final _nodeIdTokenRe = RegExp(r'^(?:node|id):(\d+)(?::(.+))?$', caseSensitive: false);
final _nodeKeyTokenRe = RegExp(
  r'^(nodekey:[0-9a-zA-Z_-]+)(?::(.+))?$',
  caseSensitive: false,
);
final _groupTokenRe = RegExp(r'^(group:[^:]+)(?::(.+))?$', caseSensitive: false);
final _internetTokenRe = RegExp(r'^autogroup:internet(?::(.+))?$', caseSensitive: false);

bool isIPv4OrCidr(String str) {
  final s = str.trim();
  if (!_ipv4OrCidrRe.hasMatch(s)) return false;
  final parts = s.split('/');
  if (parts.length == 2) {
    final mask = int.tryParse(parts[1]);
    if (mask == null || mask < 0 || mask > 32) return false;
  }
  for (final oct in parts[0].split('.')) {
    final v = int.tryParse(oct);
    if (v == null || v < 0 || v > 255) return false;
  }
  return true;
}

bool isIPv6Address(String value) {
  final raw = value.trim();
  final zone = raw.indexOf('%');
  if (zone == raw.length - 1) return false;
  final ip = zone < 0 ? raw : raw.substring(0, zone);
  if (!ip.contains(':') || !RegExp(r'^[a-f0-9:.]+$', caseSensitive: false).hasMatch(ip)) {
    return false;
  }
  return Uri.tryParse('http://[$ip]/') != null;
}

bool isIPv6OrPrefix(String value) {
  final raw = value.trim();
  if (isIPv6Address(raw)) return true;
  final slash = raw.lastIndexOf('/');
  if (slash < 0 || raw.contains('%')) return false;
  final bits = raw.substring(slash + 1);
  final parsed = int.tryParse(bits);
  return parsed != null && parsed >= 0 && parsed <= 128 && isIPv6Address(raw.substring(0, slash));
}

String normalizeNodeKey(String? raw) {
  final s = (raw ?? '').trim();
  if (s.isEmpty) return '';
  final m = _hex64Re.firstMatch(s);
  if (m != null) return 'nodekey:${m.group(1)!.toLowerCase()}';
  return s.toLowerCase();
}

String memberSelector(Json? member) {
  if (member == null) return '';
  final id = member['id'];
  final intId = id is int ? id : int.tryParse('$id');
  if (intId != null && intId > 0) return 'node:$intId';
  final rawNk = '${member['nodeKey'] ?? ''}'.trim();
  if (rawNk.isEmpty) return '';
  final norm = normalizeNodeKey(rawNk);
  if (norm.startsWith('nodekey:') && !_zeroHexRe.hasMatch(norm)) return norm;
  return rawNk.startsWith('nodekey:') ? rawNk : 'nodekey:$rawNk';
}

bool memberMatchesSelector(Json? member, String sel) {
  if (member == null) return false;
  final s = sel.trim();
  final id = member['id'];
  final intId = id is int ? id : int.tryParse('$id');
  final nm = _nodeIdSelRe.firstMatch(s);
  if (nm != null && intId != null && intId > 0 && int.tryParse(nm.group(1)!) == intId) {
    return true;
  }
  final nk = '${member['nodeKey'] ?? ''}'.trim();
  if (s.toLowerCase().startsWith('nodekey:') && nk.isNotEmpty) {
    return normalizeNodeKey(s) == normalizeNodeKey(nk);
  }
  return false;
}

Json? findMemberBySelector(List<Json> members, String sel) {
  for (final m in members) {
    if (memberMatchesSelector(m, sel)) return m;
  }
  return null;
}

bool _looksLikeBareIpv6(String host) =>
    host.contains(':') &&
    !host.startsWith('[') &&
    !host.contains('tag:') &&
    !host.contains('group:') &&
    !host.contains('autogroup:') &&
    !host.contains('node:') &&
    !host.contains('nodekey:');

String formatDstToken(String rawHost, String rawPorts, String proto) {
  final host = rawHost.trim().replaceAll(RegExp(r'^[\[\]]+|[\[\]]+$'), '');
  if (host.isEmpty) return '*:*';
  if (!usesBusinessPorts(proto)) {
    return _looksLikeBareIpv6(host) ? '[$host]:*' : '$host:*';
  }
  final ports = rawPorts.trim().isEmpty ? '*' : rawPorts.trim();
  if (_looksLikeBareIpv6(host)) {
    return '[$host]:$ports';
  }
  return '$host:$ports';
}

({String host, String ports}) parseDstToken(String token) {
  final trimmed = token.trim();
  if (trimmed.isEmpty) return (host: '*', ports: '*');
  if (trimmed.startsWith('[')) {
    final end = trimmed.indexOf(']');
    if (end > 0) {
      final host = trimmed.substring(1, end);
      final rest = trimmed.substring(end + 1);
      final ports = rest.startsWith(':') ? rest.substring(1) : '*';
      return (host: host, ports: ports.isEmpty ? '*' : ports);
    }
  }
  if (isIPv6OrPrefix(trimmed)) {
    return (host: trimmed, ports: '*');
  }
  final idx = trimmed.lastIndexOf(':');
  if (idx <= 0) return (host: trimmed, ports: '*');
  final left = trimmed.substring(0, idx);
  final right = trimmed.substring(idx + 1);
  if (_bareSelectorPrefix.hasMatch(left) && !right.contains(':')) {
    return (host: trimmed, ports: '*');
  }
  return (host: left, ports: right.isEmpty ? '*' : right);
}

bool validBusinessPorts(String ports) {
  final raw = ports.trim();
  if (raw == '*') return true;
  if (raw.isEmpty) return false;
  for (final part in raw.split(',')) {
    final m = RegExp(r'^(\d+)(?:-(\d+))?$').firstMatch(part.trim());
    if (m == null) return false;
    final first = int.parse(m.group(1)!);
    final last = int.parse(m.group(2) ?? m.group(1)!);
    if (first < 1 || last > 65535 || first > last) return false;
  }
  return true;
}

bool hasExplicitPort(String raw) {
  final value = raw.trim();
  if (value.isEmpty || value == '*') return false;
  if (value == '*:*') return true;
  if (isIPv4OrCidr(value) || isIPv6OrPrefix(value)) return false;
  final colon = value.lastIndexOf(':');
  if (colon <= 0) return false;
  final head = value.substring(0, colon);
  if (!head.contains(':') && _bareSelectorPrefix.hasMatch(head)) return false;
  return validBusinessPorts(value.substring(colon + 1).trim());
}

({String target, String port, String err}) splitAclTarget(String raw) {
  final value = raw.trim();
  if (value.isEmpty) return (target: '', port: '', err: 'Empty target');
  if (value == '*' || value == '*:*') {
    return (target: '*', port: '*', err: '');
  }
  if (isIPv4OrCidr(value) || isIPv6OrPrefix(value)) {
    return (target: value, port: '*', err: '');
  }
  final colon = value.lastIndexOf(':');
  if (colon <= 0) {
    return (target: value, port: '*', err: '');
  }
  final head = value.substring(0, colon);
  if (!head.contains(':') && _bareSelectorPrefix.hasMatch(head)) {
    return (target: value, port: '*', err: '');
  }
  final target = head.replaceAll(RegExp(r'^[\[\]]+|[\[\]]+$'), '').trim();
  final port = value.substring(colon + 1).trim();
  if (!validBusinessPorts(port)) {
    return (target: target, port: port, err: 'Invalid port "$port"');
  }
  return (target: target, port: port, err: '');
}

String parseCustomDstInput(String rawInput, String activePort, String proto) {
  final raw = rawInput.trim();
  if (raw.isEmpty) return '';
  if (!usesBusinessPorts(proto)) {
    final parsed = splitAclTarget(raw);
    return formatDstToken(parsed.err.isEmpty ? parsed.target : raw, '*', proto);
  }
  if (hasExplicitPort(raw)) {
    final parsed = splitAclTarget(raw);
    return formatDstToken(parsed.target, parsed.port, proto);
  }
  return formatDstToken(raw, activePort, proto);
}

({
  List<String> selectedNodes,
  List<String> extra,
  Map<String, List<String>> originalByCanonical,
}) splitGroupMembers(
  List<String> items,
  List<Json> policyMembers,
) {
  final selectedNodes = <String>[];
  final extra = <String>[];
  final originalByCanonical = <String, List<String>>{};
  for (final raw in items) {
    final item = raw.trim();
    if (item.isEmpty) continue;
    final mem = findMemberBySelector(policyMembers, item);
    final sel = memberSelector(mem);
    if (sel.isNotEmpty) {
      if (!selectedNodes.contains(sel)) selectedNodes.add(sel);
      final list = originalByCanonical.putIfAbsent(sel, () => <String>[]);
      if (!list.contains(item)) list.add(item);
    } else if (!extra.contains(item)) {
      extra.add(item);
    }
  }
  return (
    selectedNodes: selectedNodes,
    extra: extra,
    originalByCanonical: originalByCanonical,
  );
}

List<String> mergeGroupMembers(
  Iterable<String> selectedNodes,
  Iterable<String> extraItems,
  Map<String, List<String>> originalByCanonical,
) {
  final out = <String>[];
  void pushUnique(String raw) {
    final clean = raw.trim();
    if (clean.isNotEmpty && !out.contains(clean)) out.add(clean);
  }

  for (final sel in selectedNodes) {
    final originals = originalByCanonical[sel];
    if (originals != null && originals.isNotEmpty) {
      for (final orig in originals) {
        pushUnique(orig);
      }
    } else {
      pushUnique(sel);
    }
  }
  for (final item in extraItems) {
    pushUnique(item);
  }
  return out;
}

String formatAclToken(
  String token, {
  List<Json> members = const [],
  Map<String, List<String>> groups = const {},
  String internetLabel = 'Internet',
}) {
  final clean = token.trim();
  if (clean.isEmpty || clean == '*' || clean == '*:*') return clean;

  final im = _internetTokenRe.firstMatch(clean);
  if (im != null) {
    final port = im.group(1);
    return port != null && port.isNotEmpty ? '$internetLabel:$port' : internetLabel;
  }

  final nm = _nodeIdTokenRe.firstMatch(clean);
  if (nm != null) {
    final id = int.tryParse(nm.group(1)!);
    final port = nm.group(2);
    final mem = id == null
        ? null
        : members.where((m) => int.tryParse('${m['id']}') == id).firstOrNull;
    final name = mem != null ? '${mem['name']} (node:$id)' : 'node:$id';
    return port != null && port.isNotEmpty ? '$name:$port' : name;
  }

  final km = _nodeKeyTokenRe.firstMatch(clean);
  if (km != null) {
    final baseSel = km.group(1)!;
    final port = km.group(2);
    final mem = findMemberBySelector(members, baseSel);
    String label;
    if (mem != null) {
      final id = int.tryParse('${mem['id']}');
      label = id != null && id > 0 ? '${mem['name']} (node:$id)' : '${mem['name']}';
    } else {
      final hex = baseSel.substring(8);
      label = hex.length > 12
          ? 'nodekey:${hex.substring(0, 6)}…${hex.substring(hex.length - 4)}'
          : baseSel;
    }
    return port != null && port.isNotEmpty ? '$label:$port' : label;
  }

  final gm = _groupTokenRe.firstMatch(clean);
  if (gm != null) {
    final gName = gm.group(1)!;
    final port = gm.group(2);
    final count = (groups[gName] ?? const []).length;
    final base = '$gName ($count)';
    return port != null && port.isNotEmpty ? '$base:$port' : base;
  }

  return clean;
}

String validateAclPrincipal(
  String sel, {
  Map<String, String> hosts = const {},
  Map<String, List<String>> groups = const {},
  required bool isSrc,
}) {
  final s = sel.trim();
  if (s.isEmpty) return 'Empty selector';
  if (s == '*' || s.toLowerCase() == overlaySelector) return '';
  if (s.toLowerCase() == 'autogroup:internet') {
    return isSrc ? 'autogroup:internet cannot be used as Src' : '';
  }
  if (hosts.containsKey(s)) return '';
  if (s.startsWith('group:')) {
    return groups.containsKey(s) ? '' : 'Undefined group "$s"';
  }
  if (s.startsWith('tag:')) return s.length > 4 ? '' : 'Empty tag';
  if (_nodeIdSelRe.hasMatch(s)) return '';
  if (s.toLowerCase().startsWith('nodekey:')) {
    if (_hex64Re.hasMatch(s) && !_zeroHexRe.hasMatch(s)) return '';
    if (s.length > 16) return '';
    return 'Invalid nodekey selector "$s"';
  }
  if (isIPv4OrCidr(s) || isIPv6OrPrefix(s)) return '';
  return 'Invalid selector "$s" (use node:<id>, nodekey:<hex>, tag:, group:, host, or CIDR)';
}

List<String> validateAclRule(
  Json rule, {
  Map<String, String> hosts = const {},
  Map<String, List<String>> groups = const {},
}) {
  final errs = <String>[];
  final act = '${rule['action'] ?? 'accept'}'.trim().toLowerCase();
  if (act != 'accept' && act != 'drop') {
    errs.add('Invalid action "${rule['action']}"');
  }
  final proto = '${rule['proto'] ?? '*'}';
  if (aclProtocol(proto).isEmpty) {
    errs.add('Unsupported protocol "$proto"');
  }
  final srcs = (rule['src'] as List? ?? const []).map((e) => '$e').toList();
  final dsts = (rule['dst'] as List? ?? const []).map((e) => '$e').toList();
  if (srcs.isEmpty) errs.add('Src required');
  if (dsts.isEmpty) errs.add('Dst required');
  for (final s in srcs) {
    final e = validateAclPrincipal(s, hosts: hosts, groups: groups, isSrc: true);
    if (e.isNotEmpty) errs.add(e);
  }
  for (final d in dsts) {
    final parsed = splitAclTarget(d);
    if (parsed.err.isNotEmpty) {
      errs.add(parsed.err);
    } else {
      final e = validateAclPrincipal(
        parsed.target,
        hosts: hosts,
        groups: groups,
        isSrc: false,
      );
      if (e.isNotEmpty) errs.add(e);
    }
  }
  return errs;
}

List<String> splitCsvTokens(String input) => input
    .split(RegExp(r'[,;\n]+'))
    .map((s) => s.trim())
    .where((s) => s.isNotEmpty)
    .toList(growable: false);

Json ensureAclMap(Json policy) {
  final raw = policy['acl'];
  if (raw is Json) return raw;
  final next = <String, dynamic>{
    'groups': <String, dynamic>{},
    'hosts': <String, dynamic>{},
    'acls': <dynamic>[],
  };
  policy['acl'] = next;
  return next;
}

List<Json> readAclRules(Json policy) {
  final acl = policy['acl'];
  if (acl is! Map) return <Json>[];
  final list = acl['acls'];
  if (list is! List) return <Json>[];
  return list.whereType<Json>().toList();
}

Map<String, List<String>> readAclGroups(Json policy) {
  final acl = policy['acl'];
  if (acl is! Map) return {};
  final raw = acl['groups'];
  if (raw is! Map) return {};
  return {
    for (final entry in raw.entries)
      '${entry.key}': (entry.value as List? ?? const [])
          .map((e) => '$e')
          .toList(),
  };
}

Map<String, String> readAclHosts(Json policy) {
  final acl = policy['acl'];
  if (acl is! Map) return {};
  final raw = acl['hosts'];
  if (raw is! Map) return {};
  return {for (final entry in raw.entries) '${entry.key}': '${entry.value}'};
}

List<Json> readPolicyMembers(Json policy) {
  final raw = policy['members'];
  if (raw is! List) return <Json>[];
  return raw.whereType<Json>().toList();
}

Json ensureDnsMap(Json policy) {
  final raw = policy['dns'];
  if (raw is Json) return raw;
  final next = <String, dynamic>{
    'magicDNS': false,
    'baseDomain': '',
    'nameservers': <dynamic>[],
  };
  policy['dns'] = next;
  return next;
}

({List<Json> prepend, List<Json> append}) buildPresetRulePlan({
  required String scenario,
  required String source,
  required String target,
  bool allowAccess = true,
  bool allowInternet = true,
}) {
  final src = source.trim().isEmpty ? '*' : source.trim();
  final dst = target.trim();
  switch (scenario) {
    case 'oneway':
    case 'isolate':
      if (dst.isEmpty) return (prepend: const [], append: const []);
      final prepend = <Json>[
        {
          'action': 'drop',
          'proto': '*',
          'src': [dst],
          'dst': ['*:*'],
        },
      ];
      final dstList = <String>[
        if (allowAccess) formatDstToken(dst, '*', '*'),
        if (allowInternet) 'autogroup:internet:*',
      ];
      final append = dstList.isEmpty
          ? const <Json>[]
          : <Json>[
              {
                'action': 'accept',
                'proto': '*',
                'src': [src],
                'dst': dstList,
              },
            ];
      return (prepend: prepend, append: append);
    case 'exit':
    case 'internet':
      return (
        prepend: const [],
        append: <Json>[
          {
            'action': 'accept',
            'proto': '*',
            'src': [src],
            'dst': ['autogroup:internet:*'],
          },
        ],
      );
    case 'mesh':
    case 'fullmesh':
    default:
      return (
        prepend: const [],
        append: <Json>[
          {
            'action': 'accept',
            'proto': '*',
            'src': [overlaySelector],
            'dst': ['$overlaySelector:*'],
          },
        ],
      );
  }
}

List<Json> buildQuickScenarioRules({
  required String scenario,
  required String source,
  required String target,
  bool allowInternet = true,
}) {
  final plan = buildPresetRulePlan(
    scenario: scenario,
    source: source,
    target: target,
    allowInternet: allowInternet,
  );
  return [...plan.prepend, ...plan.append];
}
