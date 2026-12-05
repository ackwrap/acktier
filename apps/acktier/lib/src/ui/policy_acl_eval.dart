import '../services/center.dart';
import 'policy_acl_helpers.dart';

List<int>? _protoNumbers(String raw, {String? family}) {
  final trimmed = raw.trim().toLowerCase();
  if (trimmed == 'icmpv6') return const [58];
  final p = aclProtocol(trimmed);
  if (p.isEmpty) return const [];
  if (p == '*' || p == '0') return null;
  if (p == 'tcp' || p == '6') return const [6];
  if (p == 'udp' || p == '17') return const [17];
  if (p == 'icmp') {
    if (family == 'ipv4') return const [1];
    if (family == 'ipv6') return const [58];
    return const [1, 58];
  }
  if (p == 'gre' || p == '47') return const [47];
  final n = int.tryParse(p);
  if (n != null && n >= 1 && n <= 255) return [n];
  return const [];
}

bool protoMatches(String ruleProto, String queryProto, {String? family}) {
  final rNums = _protoNumbers(ruleProto);
  final qNums = _protoNumbers(queryProto, family: family);
  if (rNums == null || qNums == null) return true;
  return rNums.any(qNums.contains);
}

List<int>? _parseIpBytes(String rawIp) {
  final ip = rawIp.trim().split('%').first;
  if (ip.isEmpty) return null;
  try {
    return ip.contains(':') ? Uri.parseIPv6Address(ip) : Uri.parseIPv4Address(ip);
  } on FormatException {
    return null;
  }
}

bool ipMatchesCidr(String ipStr, String cidrOrIp) {
  final ip = ipStr.trim();
  final spec = cidrOrIp.trim();
  if (ip.isEmpty || spec.isEmpty) return false;
  final slash = spec.lastIndexOf('/');
  final netPart = slash < 0 ? spec : spec.substring(0, slash);
  final ipBytes = _parseIpBytes(ip);
  final netBytes = _parseIpBytes(netPart);
  if (ipBytes == null || netBytes == null || ipBytes.length != netBytes.length) {
    return false;
  }
  final maxBits = ipBytes.length * 8;
  final bits = slash < 0 ? maxBits : int.tryParse(spec.substring(slash + 1));
  if (bits == null || bits < 0 || bits > maxBits) return false;
  final fullBytes = bits ~/ 8;
  for (var i = 0; i < fullBytes; i++) {
    if (ipBytes[i] != netBytes[i]) return false;
  }
  final rem = bits % 8;
  if (rem > 0) {
    final mask = (0xff << (8 - rem)) & 0xff;
    if ((ipBytes[fullBytes] & mask) != (netBytes[fullBytes] & mask)) {
      return false;
    }
  }
  return true;
}

bool _memberHasFamily(Json? m, String? family) {
  if (family == null || m == null) return true;
  return family == 'ipv4'
      ? '${m['ipv4'] ?? ''}'.trim().isNotEmpty
      : '${m['ipv6'] ?? ''}'.trim().isNotEmpty;
}

int? _ipv4SubnetIndex(String ip) {
  final bytes = _parseIpBytes(ip);
  if (bytes == null || bytes.length != 4) return null;
  return (bytes[0] << 16) | (bytes[1] << 8) | bytes[2];
}

bool _overlayContains(Object? overlay, String ip) {
  if (overlay is! Json) return false;
  final ipv4Pool = '${overlay['ipv4Pool'] ?? ''}';
  final subnet = _ipv4SubnetIndex(ip);
  final last = _ipv4SubnetIndex('${overlay['ipv4LastSubnet'] ?? ''}');
  if (subnet != null && last != null) {
    final first = _ipv4SubnetIndex(ipv4Pool.split('/').first);
    return first != null && subnet >= first && subnet <= last;
  }
  return ipMatchesCidr(ip, ipv4Pool) ||
      ipMatchesCidr(ip, '${overlay['ipv6Pool'] ?? ''}');
}

List<Json> resolveSelectorMembers(
  Json policy,
  String sel, {
  String? family,
}) {
  final s = sel.trim();
  final members = readPolicyMembers(policy);
  if (s == '*') {
    return members
        .where((m) => _memberHasFamily(m, family))
        .toList(growable: false);
  }
  if (s.toLowerCase() == overlaySelector) {
    final overlay = policy['overlay'];
    return [
      for (final member in members)
        if ((family != 'ipv6' &&
                _overlayContains(overlay, '${member['ipv4'] ?? ''}')) ||
            (family != 'ipv4' &&
                _overlayContains(overlay, '${member['ipv6'] ?? ''}')))
          member,
    ];
  }
  if (s.startsWith('group:')) {
    final groups = readAclGroups(policy);
    final seen = <String, Json>{};
    for (final item in groups[s] ?? const <String>[]) {
      for (final m in resolveSelectorMembers(policy, item, family: family)) {
        final key = memberSelector(m);
        seen[key.isNotEmpty ? key : '${m['name']}'] = m;
      }
    }
    return seen.values.toList(growable: false);
  }
  if (s.startsWith('tag:')) {
    return members
        .where(
          (m) =>
              (m['tags'] as List? ?? const []).map((e) => '$e').contains(s) &&
              _memberHasFamily(m, family),
        )
        .toList(growable: false);
  }
  final found = findMemberBySelector(members, s);
  if (found != null) {
    return _memberHasFamily(found, family) ? [found] : const <Json>[];
  }

  final hosts = readAclHosts(policy);
  final cidr = hosts[s] ?? s;
  if (family == 'ipv4') {
    return isIPv4OrCidr(cidr)
        ? members
              .where(
                (m) =>
                    '${m['ipv4'] ?? ''}'.trim().isNotEmpty &&
                    ipMatchesCidr('${m['ipv4']}', cidr),
              )
              .toList(growable: false)
        : const <Json>[];
  }
  if (family == 'ipv6') {
    return isIPv6OrPrefix(cidr)
        ? members
              .where(
                (m) =>
                    '${m['ipv6'] ?? ''}'.trim().isNotEmpty &&
                    ipMatchesCidr('${m['ipv6']}', cidr),
              )
              .toList(growable: false)
        : const <Json>[];
  }
  if (isIPv4OrCidr(cidr) || isIPv6OrPrefix(cidr)) {
    return members
        .where(
          (m) =>
              ('${m['ipv4'] ?? ''}'.isNotEmpty &&
                  ipMatchesCidr('${m['ipv4']}', cidr)) ||
              ('${m['ipv6'] ?? ''}'.isNotEmpty &&
                  ipMatchesCidr('${m['ipv6']}', cidr)),
        )
        .toList(growable: false);
  }
  return const <Json>[];
}

String computeRuleReach(Json rule, Json policy) {
  final srcSet = <String>{};
  for (final s in (rule['src'] as List? ?? const [])) {
    for (final m in resolveSelectorMembers(policy, '$s')) {
      final key = memberSelector(m);
      srcSet.add(key.isNotEmpty ? key : '${m['name']}');
    }
  }
  var hasInternet = false;
  var hasHost = false;
  final dstSet = <String>{};
  final hosts = readAclHosts(policy);
  for (final d in (rule['dst'] as List? ?? const [])) {
    final target = splitAclTarget('$d').target;
    if (target.toLowerCase() == 'autogroup:internet') {
      hasInternet = true;
    } else if (target.toLowerCase() != overlaySelector &&
        hosts.containsKey(target)) {
      hasHost = true;
    } else {
      for (final m in resolveSelectorMembers(policy, target)) {
        final key = memberSelector(m);
        dstSet.add(key.isNotEmpty ? key : '${m['name']}');
      }
    }
  }
  final parts = <String>[];
  if (dstSet.isNotEmpty) parts.add('${dstSet.length}');
  if (hasHost) parts.add('LAN');
  if (hasInternet) parts.add('Internet');
  return '${srcSet.length} → ${parts.isEmpty ? '0' : parts.join(' + ')}';
}

bool _portMatches(String spec, int? portNum, String proto) {
  if (!usesBusinessPorts(proto)) return true;
  if (spec == '*') return true;
  if (portNum == null || portNum <= 0) return false;
  for (final part in spec.split(',')) {
    final trimmed = part.trim();
    if (trimmed.contains('-')) {
      final bounds = trimmed.split('-');
      final lo = int.tryParse(bounds[0].trim()) ?? 0;
      final hi = int.tryParse(bounds[1].trim()) ?? 0;
      if (portNum >= lo && portNum <= hi) return true;
    } else if (int.tryParse(trimmed) == portNum) {
      return true;
    }
  }
  return false;
}

({bool allowed, int ruleIndex})? evaluateRuleDecision(
  Json? policy,
  String srcSel,
  String dstTarget,
  String proto,
  String port, {
  String? family,
}) {
  if (policy == null) return null;
  final members = readPolicyMembers(policy);
  final srcMember = findMemberBySelector(members, srcSel);
  if (srcMember == null) return null;
  final srcKey = memberSelector(srcMember);
  final rules = readAclRules(policy);
  final pLower = proto.trim().toLowerCase();
  final portNum = int.tryParse(port.trim());

  ({bool allowed, int ruleIndex}) evalInFamily(String? fam) {
    if (fam != null && !_memberHasFamily(srcMember, fam)) {
      return (allowed: false, ruleIndex: 0);
    }
    for (var i = 0; i < rules.length; i++) {
      final r = rules[i];
      var f = fam;
      if (dstTarget.startsWith('host:')) {
        final hostName = dstTarget.substring(5);
        final hostVal = readAclHosts(policy)[hostName] ?? '';
        final hostFam = isIPv6OrPrefix(hostVal)
            ? 'ipv6'
            : (isIPv4OrCidr(hostVal) ? 'ipv4' : fam);
        if (hostFam != null && !_memberHasFamily(srcMember, hostFam)) continue;
        f = hostFam ?? fam;
      }
      if (!protoMatches('${r['proto'] ?? '*'}', pLower, family: f)) continue;

      final srcMatch = (r['src'] as List? ?? const []).any(
        (s) => resolveSelectorMembers(policy, '$s', family: f)
            .any((m) => memberSelector(m) == srcKey),
      );
      if (!srcMatch) continue;

      final dstMatch = (r['dst'] as List? ?? const []).any((d) {
        final parsed = splitAclTarget('$d');
        final specPort = parsed.port.isEmpty ? '*' : parsed.port;
        if (!_portMatches(specPort, portNum, pLower)) return false;
        final target = parsed.target;
        if (dstTarget == 'autogroup:internet') {
          return target.toLowerCase() == 'autogroup:internet' || target == '*';
        }
        if (dstTarget.startsWith('host:')) {
          final hostName = dstTarget.substring(5);
          final hostVal = readAclHosts(policy)[hostName];
          if (target.toLowerCase() == overlaySelector) {
            return _overlayContains(
              policy['overlay'],
              hostVal?.split('/').first ?? '',
            );
          }
          if (target == hostName || target == '*') return true;
          if (hostVal != null &&
              (isIPv4OrCidr(target) || isIPv6OrPrefix(target))) {
            return ipMatchesCidr(hostVal.split('/').first, target);
          }
          return false;
        }
        return resolveSelectorMembers(policy, target, family: f)
            .any((m) => memberMatchesSelector(m, dstTarget));
      });
      if (!dstMatch) continue;
      final action = '${r['action'] ?? 'accept'}'.trim().toLowerCase();
      return (allowed: action == 'accept', ruleIndex: i + 1);
    }
    final dstMember = findMemberBySelector(members, dstTarget);
    final icmpProto = fam == 'ipv6' ? 58 : 1;
    final allowed =
        fam != null &&
        (_protoNumbers(pLower, family: fam)?.contains(icmpProto) ?? false) &&
        dstMember != null &&
        _memberHasFamily(dstMember, fam);
    return (allowed: allowed, ruleIndex: 0);
  }

  if (family != null) return evalInFamily(family);
  if (dstTarget != 'autogroup:internet' && !dstTarget.startsWith('host:')) {
    final dstMember = findMemberBySelector(members, dstTarget);
    if (dstMember != null) {
      if (_memberHasFamily(srcMember, 'ipv4') &&
          _memberHasFamily(dstMember, 'ipv4')) {
        return evalInFamily('ipv4');
      }
      if (_memberHasFamily(srcMember, 'ipv6') &&
          _memberHasFamily(dstMember, 'ipv6')) {
        return evalInFamily('ipv6');
      }
      if (_memberHasFamily(srcMember, 'ipv4') ||
          _memberHasFamily(srcMember, 'ipv6') ||
          _memberHasFamily(dstMember, 'ipv4') ||
          _memberHasFamily(dstMember, 'ipv6')) {
        return (allowed: false, ruleIndex: 0);
      }
    }
  }
  return evalInFamily(null);
}

class AccessMatrixRow {
  const AccessMatrixRow({
    required this.key,
    required this.name,
    required this.ip,
    required this.target,
    required this.draft,
    required this.published,
    required this.changed,
  });

  final String key;
  final String name;
  final String ip;
  final String target;
  final ({bool allowed, int ruleIndex})? draft;
  final ({bool allowed, int ruleIndex})? published;
  final bool changed;
}

List<AccessMatrixRow> evaluateAccessMatrix(
  Json draftPolicy,
  Json? basePolicy, {
  required String srcSelector,
  required String dstTarget,
  required String proto,
  required String port,
}) {
  final members = readPolicyMembers(draftPolicy);
  final srcMember = findMemberBySelector(members, srcSelector);
  final srcKey = memberSelector(srcMember);
  final hosts = readAclHosts(draftPolicy);
  final baseHosts = basePolicy == null ? const <String, String>{} : readAclHosts(basePolicy);

  final targets =
      <({String key, String name, String ip, String target, String? family})>[];
  void pushMemberTargets(Json m) {
    final sel = memberSelector(m);
    final v4 = '${m['ipv4'] ?? ''}'.trim();
    final v6 = '${m['ipv6'] ?? ''}'.trim();
    if (v4.isNotEmpty && v6.isNotEmpty) {
      targets.add((
        key: '$sel:v4',
        name: '${m['name'] ?? sel} (IPv4)',
        ip: v4,
        target: sel,
        family: 'ipv4',
      ));
      targets.add((
        key: '$sel:v6',
        name: '${m['name'] ?? sel} (IPv6)',
        ip: v6,
        target: sel,
        family: 'ipv6',
      ));
    } else if (v4.isNotEmpty) {
      targets.add((
        key: sel,
        name: '${m['name'] ?? sel}',
        ip: v4,
        target: sel,
        family: 'ipv4',
      ));
    } else if (v6.isNotEmpty) {
      targets.add((
        key: sel,
        name: '${m['name'] ?? sel}',
        ip: v6,
        target: sel,
        family: 'ipv6',
      ));
    } else {
      targets.add((
        key: sel.isNotEmpty ? sel : '${m['name'] ?? ''}',
        name: '${m['name'] ?? sel}',
        ip: sel,
        target: sel,
        family: null,
      ));
    }
  }

  if (dstTarget.isNotEmpty) {
    if (dstTarget == 'autogroup:internet') {
      targets.add((
        key: 'internet',
        name: 'Internet (Exit)',
        ip: '0.0.0.0/0',
        target: 'autogroup:internet',
        family: 'ipv4',
      ));
    } else if (dstTarget.startsWith('host:')) {
      final hname = dstTarget.substring(5);
      final cidr = hosts[hname] ?? baseHosts[hname] ?? '';
      final fam = isIPv6OrPrefix(cidr)
          ? 'ipv6'
          : (isIPv4OrCidr(cidr) ? 'ipv4' : null);
      targets.add((
        key: dstTarget,
        name: hname,
        ip: cidr,
        target: dstTarget,
        family: fam,
      ));
    } else {
      final m = findMemberBySelector(members, dstTarget);
      if (m != null) pushMemberTargets(m);
    }
  } else {
    for (final m in members) {
      final sel = memberSelector(m);
      if (sel.isNotEmpty && sel == srcKey) continue;
      pushMemberTargets(m);
    }
    for (final entry in hosts.entries) {
      final fam = isIPv6OrPrefix(entry.value)
          ? 'ipv6'
          : (isIPv4OrCidr(entry.value) ? 'ipv4' : null);
      targets.add((
        key: 'host:${entry.key}',
        name: entry.key,
        ip: entry.value,
        target: 'host:${entry.key}',
        family: fam,
      ));
    }
    targets.add((
      key: 'internet',
      name: 'Internet (Exit)',
      ip: '0.0.0.0/0',
      target: 'autogroup:internet',
      family: 'ipv4',
    ));
  }

  return targets.map((row) {
    final draft = evaluateRuleDecision(
      draftPolicy,
      srcKey,
      row.target,
      proto,
      port,
      family: row.family,
    );
    final published = basePolicy == null
        ? null
        : evaluateRuleDecision(
            basePolicy,
            srcKey,
            row.target,
            proto,
            port,
            family: row.family,
          );
    final changed = published != null &&
        draft != null &&
        (published.allowed != draft.allowed || published.ruleIndex != draft.ruleIndex);
    return AccessMatrixRow(
      key: row.key,
      name: row.name,
      ip: row.ip,
      target: row.target,
      draft: draft,
      published: published,
      changed: changed,
    );
  }).toList(growable: false);
}
