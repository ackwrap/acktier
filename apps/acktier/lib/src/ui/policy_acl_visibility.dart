import '../services/center.dart';
import 'device_labels.dart';
import 'policy_acl_helpers.dart';

bool isExitSelector(String value, {Map<String, String> hosts = const {}}) {
  final target = splitAclTarget(value).target;
  return target.toLowerCase() == 'autogroup:internet' ||
      isDefaultRoute(target) ||
      isDefaultRoute(hosts[target]);
}

/// For read-only device details and the policy preview, never for submission.
Json policyRecordPreview(Json record) => {
  for (final e in record.entries)
    if (!e.key.startsWith('exit') &&
        e.key != 'canExit' &&
        e.key != 'isExitNode')
      e.key: switch (e.value) {
        final Json nested => policyRecordPreview(nested),
        final List values => [
          for (final value in values)
            if (!isDefaultRoute(value))
              value is Json ? policyRecordPreview(value) : value,
        ],
        _ => e.value,
      },
};

/// A display projection, never the source for signing or simulating policy.
/// Keep the original indices for edits and for the simulator's rule numbers.
class PolicyAclView {
  PolicyAclView({
    required List<Json> rules,
    required Map<String, List<String>> groups,
    required Map<String, String> hosts,
    required this.showExitInfo,
  }) : _originalGroups = groups,
       _originalHosts = hosts {
    this.hosts = showExitInfo
        ? hosts
        : {
            for (final e in hosts.entries)
              if (!isDefaultRoute(e.value)) e.key: e.value,
          };
    this.groups = showExitInfo
        ? groups
        : {
            for (final e in groups.entries)
              e.key: e.value.where((v) => !_hidden(v)).toList(),
          };
    for (final (index, rule) in rules.indexed) {
      final visible = showExitInfo ? rule : _visibleRule(rule);
      if (visible != null) indexed.add((index, visible));
    }
  }

  final bool showExitInfo;
  final Map<String, List<String>> _originalGroups;
  final Map<String, String> _originalHosts;
  late final Map<String, List<String>> groups;
  late final Map<String, String> hosts;
  final indexed = <(int, Json)>[];

  bool _hidden(String value) => isExitSelector(value, hosts: _originalHosts);

  bool hiddenAlias(String alias) =>
      !showExitInfo && isDefaultRoute(_originalHosts[alias]);

  List<String> groupValues(String name, List<String> values) => showExitInfo
      ? values
      : [...values, ...?_originalGroups[name]?.where(_hidden)];

  Json? _visibleRule(Json rule) {
    var visible = rule;
    for (final field in ['src', 'dst']) {
      final values = rule[field] as List? ?? const [];
      final kept = values.where((s) => !_hidden('$s')).toList();
      if (kept.length == values.length) continue;
      if (kept.isEmpty) return null;
      visible = {...visible, field: kept};
    }
    return visible;
  }

  /// A mixed rule matches a cross product. Keep its hidden sources × all
  /// destinations and visible sources × hidden destinations, with the original
  /// action and protocol, even when the visible part is deleted or changed.
  void replace(List<Json> rules, int index, Json? edited) {
    final original = rules[index];
    final retained = <Json>[];
    if (!showExitInfo) {
      var remaining = original;
      for (final field in ['src', 'dst']) {
        final values = original[field] as List? ?? const [];
        final hidden = values.where((s) => _hidden('$s')).toList();
        if (hidden.isEmpty) continue;
        retained.add({...remaining, field: hidden});
        remaining = {
          ...remaining,
          field: values.where((s) => !_hidden('$s')).toList(),
        };
      }
    }
    rules.replaceRange(index, index + 1, [...retained, ?edited]);
  }

  Json preview(Json policy) => policyRecordPreview({
    ...policy,
    'acl': {
      ...?policy['acl'] as Json?,
      'hosts': hosts,
      'groups': groups,
      'acls': [for (final (_, rule) in indexed) rule],
    },
  });
}
