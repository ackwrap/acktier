import '../services/center.dart';

bool isIcmpProto(String proto) {
  final p = proto.trim().toLowerCase();
  return p == 'icmp' || p == 'icmpv6';
}

bool _looksLikeBareIpv6(String host) =>
    host.contains(':') && !host.startsWith('[') && !host.contains('tag:') && !host.contains('group:') && !host.contains('autogroup:');

String formatDstToken(String rawHost, String rawPorts, String proto) {
  final host = rawHost.trim();
  if (host.isEmpty) return '*:*';
  if (isIcmpProto(proto)) {
    return '$host:*';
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
  final idx = trimmed.lastIndexOf(':');
  if (idx <= 0) return (host: trimmed, ports: '*');
  final left = trimmed.substring(0, idx);
  final right = trimmed.substring(idx + 1);
  // Avoid splitting bare prefix like tag:server when no port suffix was given
  if ((left == 'tag' || left == 'group' || left == 'autogroup') &&
      !right.contains(':')) {
    return (host: trimmed, ports: '*');
  }
  return (host: left, ports: right.isEmpty ? '*' : right);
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

List<Json> buildQuickScenarioRules({
  required String scenario,
  required String source,
  required String target,
  bool allowInternet = true,
}) {
  final src = source.trim().isEmpty ? '*' : source.trim();
  final dst = target.trim().isEmpty ? '*' : target.trim();
  switch (scenario) {
    case 'isolate':
      return [
        {
          'action': 'accept',
          'proto': '*',
          'src': [src],
          'dst': [formatDstToken(dst, '*', '*')],
        },
        if (allowInternet)
          {
            'action': 'accept',
            'proto': '*',
            'src': [dst],
            'dst': ['autogroup:internet:*'],
          },
      ];
    case 'internet':
      return [
        {
          'action': 'accept',
          'proto': '*',
          'src': [src],
          'dst': ['autogroup:internet:*'],
        },
      ];
    case 'fullmesh':
    default:
      return [
        {
          'action': 'accept',
          'proto': '*',
          'src': ['*'],
          'dst': ['*:*'],
        },
      ];
  }
}
