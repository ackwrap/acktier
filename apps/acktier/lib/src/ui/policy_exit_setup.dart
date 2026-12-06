import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import 'policy_acl_helpers.dart';

const _defaultRoute = '0.0.0.0/0';
final _publicKey = RegExp(r'^(?:nodekey:|mkey:)?([0-9a-fA-F]{64})$');
final _zeroKey = RegExp(r'^0+$');
final _ipv4Address = RegExp(r'^(?:\d{1,3}\.){3}\d{1,3}$');

String _keySelector(String key) {
  final hex = _publicKey.firstMatch(key.trim())?.group(1);
  return hex == null || _zeroKey.hasMatch(hex)
      ? ''
      : 'nodekey:${hex.toLowerCase()}';
}

Json? policyWithIPv4Exit(
  Json policy,
  String gatewayKey,
  Set<String> selectedKeys,
) {
  final members = readPolicyMembers(policy);
  final gateway = members
      .where((member) => member['nodeKey'] == gatewayKey)
      .firstOrNull;
  final ipv4 = (gateway?['ipv4'] as String?)?.trim() ?? '';
  final memberKeys = members.map((member) => member['nodeKey']).toSet();
  final hosts = readAclHosts(policy);
  final sources = selectedKeys.map(_keySelector).toSet();
  final gatewaySelector = _keySelector(gatewayKey);
  if (gateway == null ||
      !_ipv4Address.hasMatch(ipv4) ||
      hosts.containsKey(ipv4) ||
      sources.isEmpty ||
      !memberKeys.containsAll(selectedKeys) ||
      sources.any(
        (key) =>
            key.isEmpty || key == gatewaySelector || hosts.containsKey(key),
      )) {
    return null;
  }

  final rules = readAclRules(policy);
  final added = <Json>[];
  for (final (proto, dst) in [
    ('*', 'autogroup:internet:*'),
    ('udp', '$ipv4:53'),
  ]) {
    final covered = <Object?>{};
    for (final rule in rules) {
      final allow = const {null, '', 'accept'}.contains(rule['action']);
      final rawProto = rule['proto'] as String? ?? '';
      final ruleProto = rawProto.isEmpty ? '*' : rawProto;
      if (allow &&
          ruleProto == proto &&
          (rule['dst'] as List? ?? const []).contains(dst)) {
        covered.addAll(rule['src'] as List? ?? const []);
      }
    }
    final src = sources.where((key) => !covered.contains(key)).toList();
    if (src.isNotEmpty) {
      added.add({
        'action': 'accept',
        'proto': proto,
        'src': src,
        'dst': [dst],
      });
    }
  }

  final routes = gateway['routes'] as List? ?? const [];
  final hasRoute = routes.contains(_defaultRoute);
  if (hasRoute && added.isEmpty) return policy;
  return {
    ...policy,
    'members': [
      for (final member in members)
        if (identical(member, gateway) && !hasRoute)
          {
            ...member,
            'routes': [...routes, _defaultRoute],
          }
        else
          member,
    ],
    // Earlier matches, including explicit denies, keep their precedence.
    'acl': {
      ...?policy['acl'] as Json?,
      'acls': [...rules, ...added],
    },
  };
}

Future<Set<String>?> showIPv4ExitSetup(
  BuildContext context, {
  required Json gateway,
  required List<Json> members,
  bool immediatePublish = false,
}) {
  final selected = <String>{};
  final devices = members.where((member) {
    final key = member['nodeKey'];
    return key is String && key.isNotEmpty && key != gateway['nodeKey'];
  });
  return showDialog<Set<String>>(
    context: context,
    builder: (context) => StatefulBuilder(
      builder: (context, setState) => AlertDialog(
        title: Text(tr(context, 'Set up IPv4 exit')),
        scrollable: true,
        content: SizedBox(
          width: 420,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text('${gateway['name']} · ${gateway['ipv4']}'),
              const SizedBox(height: 12),
              Text(
                tr(
                  context,
                  'Adds public Internet access through approved exits and DNS for this device. Existing ACL rules still apply.',
                ),
              ),
              const SizedBox(height: 16),
              Text(
                tr(context, 'Devices to grant access'),
                style: Theme.of(context).textTheme.titleSmall,
              ),
              for (final device in devices)
                CheckboxListTile(
                  contentPadding: EdgeInsets.zero,
                  title: Text('${device['name']}'),
                  subtitle: Text('${device['ipv4']}'),
                  value: selected.contains(device['nodeKey']),
                  onChanged: (checked) {
                    final key = device['nodeKey'] as String;
                    setState(() {
                      if (checked == true) {
                        selected.add(key);
                      } else {
                        selected.remove(key);
                      }
                    });
                  },
                ),
            ],
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: Text(tr(context, 'Cancel')),
          ),
          FilledButton(
            onPressed: selected.isEmpty
                ? null
                : () => Navigator.pop(context, selected),
            child: Text(
              tr(
                context,
                immediatePublish ? 'Apply & publish' : 'Add to draft',
              ),
            ),
          ),
        ],
      ),
    ),
  );
}
