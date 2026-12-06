part of 'local_node_peers_view.dart';

String _peerKey(Json peer) =>
    '${peer['nodePublicKey'] ?? peer['nodeKey'] ?? peer['ipv4'] ?? peer['name']}';

class _PeerTableCells extends StatelessWidget {
  const _PeerTableCells({
    required this.node,
    required this.tags,
    required this.address,
    required this.path,
    required this.transport,
    required this.latency,
    required this.traffic,
    required this.actions,
  });

  final Widget node;
  final Widget tags;
  final Widget address;
  final Widget path;
  final Widget? transport;
  final Widget latency;
  final Widget traffic;
  final Widget actions;

  @override
  Widget build(BuildContext context) => Row(
    spacing: 8,
    children: [
      Expanded(flex: 14, child: node),
      Expanded(flex: 10, child: tags),
      Expanded(flex: 11, child: address),
      Expanded(flex: 17, child: path),
      if (transport case final control?) Expanded(flex: 11, child: control),
      Expanded(flex: 10, child: latency),
      Expanded(flex: 10, child: traffic),
      SizedBox(width: 174, child: actions),
    ],
  );
}

class _PeerMatrixRow extends StatelessWidget {
  const _PeerMatrixRow({
    super.key,
    required this.peer,
    required this.wide,
    required this.currentExit,
    required this.exitReachable,
    required this.exitRoutesMissing,
    required this.pinging,
    required this.pingNote,
    required this.onPing,
    required this.onSetExit,
    required this.showTransport,
    this.transportControl,
    this.relayControl,
  });

  final Json peer;
  final bool wide;
  final String currentExit;
  final bool exitReachable;
  final bool exitRoutesMissing;
  final bool pinging;
  final String? pingNote;
  final VoidCallback? onPing;
  final Future<void> Function(String)? onSetExit;
  final Widget? transportControl;
  final Widget? relayControl;
  final bool showTransport;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final name = '${peer['name'] ?? peer['hostname'] ?? peer['ipv4'] ?? '—'}';
    final os = '${peer['os'] ?? '—'}';
    final ip = '${peer['ipv4'] ?? ''}';
    final online = peer['online'] == true;
    final path = '${peer['activePath'] ?? 'idle'}';
    final rtt = (peer['rttMillis'] as num?)?.toDouble() ?? 0;
    final loss = peer['lossRate'] as num?;
    final latencyLabel =
        '${rtt > 0 ? '${rtt.toStringAsFixed(1)} ms' : '—'}'
        ' / ${loss == null ? '—' : '${(loss * 100).toStringAsFixed(1)}%'}';
    final rx = (peer['rxBytes'] as num?)?.toInt();
    final tx = (peer['txBytes'] as num?)?.toInt();
    final routes = (peer['approvedRoutes'] as List? ?? const [])
        .map((e) => '$e')
        .toList();
    final canExit = routes.contains('0.0.0.0/0') || routes.contains('::/0');
    final isCurrentExit =
        currentExit.isNotEmpty &&
        [name, ip, peer['ipv6'], peer['nodePublicKey']].contains(currentExit);

    final devIcon = os.contains('darwin') || name.contains('mac')
        ? Icons.laptop_mac_rounded
        : (name.contains('gw') || name.contains('router')
              ? Icons.router_rounded
              : Icons.dns_rounded);

    final pathLabel = !online
        ? tr(context, 'Offline')
        : switch (path) {
            _ when path.startsWith('unavailable-') => unavailablePeerTransport(
              context,
              path,
            ),
            _ => path,
          };
    final pathTone = !online
        ? PillTone.neutral
        : (path.startsWith('direct')
              ? PillTone.ok
              : (path == 'peer-relay' ? PillTone.info : PillTone.warn));
    final pathPill = CockpitStatusPill(
      label: pathLabel,
      tone: pathTone,
      dot: true,
      compact: true,
    );
    final pathMeta = '${peer['directAddr'] ?? peer['meshHops'] ?? ''}'
        .replaceAll(RegExp(r'\s*->\s*'), ' → ');
    final directBlockReason = '${peer['directBlockReason'] ?? ''}'.trim();
    final transport =
        transportControl ??
        (path == 'peer-relay'
            ? Align(
                alignment: AlignmentDirectional.centerStart,
                child: Tooltip(
                  message: tr(context, 'Configure each hop on its two nodes.'),
                  child: CockpitStatusPill(
                    label: tr(context, 'Per hop'),
                    tone: PillTone.info,
                    compact: true,
                  ),
                ),
              )
            : const Text('—'));

    final rolePills = peerRolePills(
      context,
      peer,
      currentExit: currentExit,
      exitReachable: exitReachable,
    );
    final punch = switch (online ? peer['udpPunch'] : null) {
      'probing' => ('Punching', PillTone.info),
      'verified' => ('Punched', PillTone.ok),
      'unconfirmed' => ('Punch timeout', PillTone.neutral),
      _ => null,
    };
    if (punch case (final label, final tone)) {
      rolePills.add(
        CockpitStatusPill(label: tr(context, label), tone: tone, compact: true),
      );
    }
    final tagsWrap = Wrap(
      spacing: 4,
      runSpacing: 4,
      crossAxisAlignment: WrapCrossAlignment.center,
      children: rolePills,
    );
    final tagsCell = rolePills.isEmpty
        ? Text('—', style: TextStyle(color: p.muted))
        : tagsWrap;

    final nodeCell = Row(
      spacing: 10,
      children: [
        RecordIcon(devIcon),
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            spacing: 2,
            children: [
              Text(
                deviceNameWithAlias(peer, name),
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: Theme.of(context).textTheme.bodySmall
                    ?.copyWith(fontWeight: FontWeight.w700),
              ),
              if (!wide)
                Text(
                  os,
                  style: Theme.of(context).textTheme.bodySmall
                      ?.copyWith(fontSize: 11.5, color: p.muted),
                ),
            ],
          ),
        ),
      ],
    );

    final ipCell = Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      spacing: 3,
      children: [
        InkWell(
          onTap: ip.isEmpty
              ? null
              : () async {
                  await Clipboard.setData(ClipboardData(text: ip));
                  if (context.mounted) showNotice(context, 'Copied');
                },
          child: Text(
            ip.isEmpty ? '—' : ip,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: const TextStyle(
              fontFamily: 'monospace',
              fontSize: 12.8,
              fontWeight: FontWeight.w600,
            ),
          ),
        ),
        if (!wide && routes.isNotEmpty)
          Wrap(
            spacing: 4,
            runSpacing: 3,
            children: [
              for (final rt in routes.take(2))
                Container(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 6,
                    vertical: 1,
                  ),
                  decoration: BoxDecoration(
                    color: p.cardSubtle,
                    borderRadius: BorderRadius.circular(5),
                    border: Border.all(color: p.border),
                  ),
                  child: Text(
                    rt,
                    style: const TextStyle(
                      fontFamily: 'monospace',
                      fontSize: 10.5,
                    ),
                  ),
                ),
            ],
          ),
      ],
    );

    final rttColor = !online || rtt <= 0
        ? p.muted
        : (rtt < 80 ? p.ok : (rtt < 220 ? p.warn : p.danger));

    final rttCell = Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      spacing: 4,
      children: [
        Text(
          online ? latencyLabel : '—',
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: TextStyle(
            fontSize: 12.2,
            fontWeight: FontWeight.w700,
            color: rttColor,
            fontFeatures: const [FontFeature.tabularFigures()],
          ),
        ),
        if (!wide && online && rtt > 0)
          ClipRRect(
            borderRadius: BorderRadius.circular(2),
            child: LinearProgressIndicator(
              value: (1.0 - (rtt / 300.0)).clamp(0.15, 1.0),
              minHeight: 4,
              backgroundColor: p.border,
              color: rttColor,
            ),
          ),
        if (pingNote case final note?) LastPeerPing(result: note),
      ],
    );

    final trafficCell = wide
        ? Text(
            '${rx == null ? '—' : formatBytesCompact(rx)} / ${tx == null ? '—' : formatBytesCompact(tx)}',
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: Theme.of(context).textTheme.bodySmall,
          )
        : Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            spacing: 2,
            children: [
              Text(
                '↓ ${rx == null ? '—' : formatBytesCompact(rx)}',
                style: TextStyle(
                  fontSize: 12,
                  color: p.ok,
                  fontWeight: FontWeight.w600,
                  fontFeatures: const [FontFeature.tabularFigures()],
                ),
              ),
              Text(
                '↑ ${tx == null ? '—' : formatBytesCompact(tx)}',
                style: TextStyle(
                  fontSize: 11.5,
                  color: p.muted,
                  fontFeatures: const [FontFeature.tabularFigures()],
                ),
              ),
            ],
          );

    final actions = Wrap(
      alignment: wide ? WrapAlignment.start : WrapAlignment.end,
      spacing: 6,
      runSpacing: 4,
      children: [
        if (onPing != null)
          OutlinedButton(
            onPressed: online && !pinging ? onPing : null,
            style: compactCockpitButtonStyle(context),
            child: Text(pinging ? '…' : 'Ping'),
          ),
        ?relayControl,
        if (onSetExit != null && isCurrentExit && exitRoutesMissing)
          OutlinedButton(
            onPressed: online ? () => onSetExit!(currentExit) : null,
            style: compactCockpitButtonStyle(context),
            child: Text(tr(context, 'Retry exit')),
          ),
        if (onSetExit case final setExit?)
          OutlinedButton(
            onPressed: isCurrentExit
                ? () => setExit('')
                : (online && canExit ? () => setExit(name) : null),
            style: compactCockpitButtonStyle(context).copyWith(
              foregroundColor: isCurrentExit
                  ? WidgetStatePropertyAll(p.danger)
                  : null,
            ),
            child: Text(
              tr(
                context,
                isCurrentExit ? 'Clear exit node' : 'Set as exit node',
              ),
            ),
          ),
      ],
    );

    if (wide) {
      return ColoredBox(
        color: isCurrentExit && exitReachable
            ? p.ok.withValues(alpha: .07)
            : Colors.transparent,
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 11, vertical: 8),
          child: _PeerTableCells(
            node: nodeCell,
            tags: tagsCell,
            address: ipCell,
            path: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              spacing: 4,
              children: [
                pathPill,
                if (pathMeta.isNotEmpty)
                  Tooltip(
                    message: pathMeta,
                    child: Text(
                      pathMeta,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: Theme.of(context).textTheme.bodySmall
                          ?.copyWith(color: p.muted),
                    ),
                  ),
                if (directBlockReason.isNotEmpty)
                  PeerDirectBlockBadge(
                    reason: directBlockReason,
                    compact: true,
                  ),
              ],
            ),
            transport: showTransport ? transport : null,
            latency: rttCell,
            traffic: trafficCell,
            actions: actions,
          ),
        ),
      );
    }

    return Padding(
      padding: const EdgeInsets.symmetric(horizontal: 11, vertical: 10),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        spacing: 8,
        children: [
          Row(
            children: [
              Expanded(child: nodeCell),
              pathPill,
            ],
          ),
          if (rolePills.isNotEmpty) tagsWrap,
          if (showTransport)
            Align(
              alignment: AlignmentDirectional.centerStart,
              child: transport,
            ),
          if (pathMeta.isNotEmpty) Text(pathMeta),
          if (directBlockReason.isNotEmpty)
            PeerDirectBlockBadge(reason: directBlockReason),
          Wrap(
            alignment: WrapAlignment.spaceBetween,
            crossAxisAlignment: WrapCrossAlignment.center,
            spacing: 12,
            runSpacing: 6,
            children: [ipCell, rttCell, trafficCell],
          ),
          if (onPing != null || relayControl != null || onSetExit != null)
            actions,
        ],
      ),
    );
  }
}
