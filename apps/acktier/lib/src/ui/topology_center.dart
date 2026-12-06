part of 'topology_preview.dart';

bool _isCenterMember(Json node) => node['centerMember'] == true;

List<Json> _topologyNodes(Json? data, TopologyCenter? center) {
  final key = data?['centerNodeKey'];
  return [
    for (final node in rows(data?['nodes']))
      if (key is String && key.isNotEmpty && key == node['key'])
        {
          ...node,
          'centerMember': true,
          'centerAddress': data?['centerAddress'] ?? center?.origin.authority,
        }
      else
        node,
  ];
}

Iterable<Json> _centerControlTargets(
  TopologyCenter? center,
  List<Json> visible,
  List<Json> links,
) {
  final hub = visible.where(_isCenterMember).firstOrNull;
  return visible.where((node) {
    if (!_hasCenterControlLink(center, node) || node == hub) return false;
    if (hub == null) return true;
    final key = node['key'];
    final hubKey = hub['key'];
    return !links.any(
      (link) =>
          (link['a'] == hubKey && link['b'] == key) ||
          (link['b'] == hubKey && link['a'] == key),
    );
  });
}

String _centerConnectionText(
  BuildContext context,
  TopologyCenter? center, {
  bool showLatency = true,
}) {
  if (center == null) return '';
  final latency = showLatency && center.relayConnected == true
      ? center.relayRttMs
      : null;
  return [
    tr(context, centerRelayStatusLabel(center)),
    if (latency != null) '${latency.toStringAsFixed(1)} ms',
  ].join(' · ');
}

List<Json> _mobileTopologyNodes(List<Json> nodes) {
  const limit = 9;
  final visible = nodes.take(limit).toList();
  final center = nodes.skip(limit).where(_isCenterMember).firstOrNull;
  if (center != null) visible[limit - 1] = center;
  return visible;
}

Map<Object?, String> _mobileTopologyLabels(
  BuildContext context,
  List<Json> nodes,
  List<Json> links,
  TopologyCenter? center,
) => {
  for (final node in nodes)
    node['key']: _isCenterMember(node)
        ? [
            _nodeLabel(node),
            if (node['ip'] case final String ip when ip.isNotEmpty) ip,
            if (node['centerAddress'] case final String address
                when address.isNotEmpty)
              address,
            ?_mobileCenterLatency(context, node, links, center),
          ].join('\n')
        : _nodeLabel(node),
};

String? _mobileCenterLatency(
  BuildContext context,
  Json node,
  List<Json> links,
  TopologyCenter? center,
) {
  final local = center?.localNodeKey;
  final key = node['key'];
  if (local == null || local.isEmpty || local == key) return null;
  final report = links
      .where(
        (link) =>
            (link['a'] == local && link['b'] == key) ||
            (link['b'] == local && link['a'] == key),
      )
      .firstOrNull;
  return report == null
      ? _centerConnectionText(context, center)
      : _linkSummary(context, report);
}
