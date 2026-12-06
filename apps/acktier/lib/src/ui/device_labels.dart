import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import 'cockpit_widgets.dart';

String deviceNameWithAlias(Json device, String name) {
  final alias = device['hostname'];
  if (alias is! String || alias.isEmpty || alias == name) return name;
  return '$name ($alias)';
}

List<Widget> peerRolePills(
  BuildContext context,
  Json peer, {
  String currentExit = '',
  bool exitReachable = true,
}) {
  final name = '${peer['name'] ?? peer['hostname'] ?? peer['ipv4'] ?? ''}';
  final ip = '${peer['ipv4'] ?? ''}';
  final routes = (peer['approvedRoutes'] as List? ?? const [])
      .map((e) => '$e')
      .toList(growable: false);
  final canExit = routes.contains('0.0.0.0/0') || routes.contains('::/0');
  final subnets = routes
      .where((r) => r != '0.0.0.0/0' && r != '::/0')
      .toList(growable: false);
  final isCurrentExit =
      currentExit.isNotEmpty &&
      [name, ip, peer['ipv6'], peer['nodePublicKey']].contains(currentExit);

  return [
    if (isCurrentExit)
      Tooltip(
        message: tr(
          context,
          exitReachable
              ? 'Currently used as this device’s exit node'
              : 'Selected as this device’s exit node',
        ),
        child: CockpitStatusPill(
          label: tr(context, exitReachable ? 'Active exit' : 'Selected exit'),
          tone: exitReachable ? PillTone.ok : PillTone.info,
          compact: true,
        ),
      )
    else if (canExit)
      Tooltip(
        message: tr(context, 'Approved to advertise a default exit route'),
        child: CockpitStatusPill(
          label: tr(context, 'Exit capable'),
          tone: PillTone.info,
          compact: true,
        ),
      ),
    if (peer['canRelay'] == true)
      Tooltip(
        message: tr(context, 'Can relay traffic for other peers'),
        child: CockpitStatusPill(
          label: tr(context, 'Can relay'),
          tone: PillTone.ok,
          compact: true,
        ),
      ),
    if (subnets.isNotEmpty)
      Tooltip(
        message: subnets.join(', '),
        child: CockpitStatusPill(
          label: tr(context, 'Subnet'),
          tone: PillTone.neutral,
          compact: true,
        ),
      ),
  ];
}
