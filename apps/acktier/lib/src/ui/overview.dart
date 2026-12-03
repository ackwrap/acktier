import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import 'cockpit_widgets.dart';
import 'shared.dart';
import 'theme.dart';
import 'topology_preview.dart';

class CenterOverview extends StatelessWidget {
  const CenterOverview(this.client, this.session, {super.key});

  final CenterClient client;
  final CenterSession session;

  @override
  Widget build(BuildContext context) => DataPage<Json>(
    desktopPanel: false,
    refreshInContent: true,
    load: () async => await client.call('GET', '/overview') as Json,
    builder: (context, data, run, busy) {
      final counts = data['counts'] as Json? ?? const {};
      final authorization = data['authorization'] as Json?;
      final relay = data['relay'] as Json?;
      final topology = data['topology'] as Json?;
      final audit = rows(data['recentAudit']);
      final updated = localTimestamp(context, data['serverTime']);
      final managed = session.managed;

      void openPolicy() => run(() async {
        final active = await client.call('GET', '/policy/active');
        if (!context.mounted) return;
        await showValue(context, 'Active signed policy', prettyJson(active));
      }, reload: false);

      void openTrust() => run(() async {
        final trust = await client.call('GET', '/trust');
        if (!context.mounted) return;
        await showValue(context, 'Trust document', prettyJson(trust));
      }, reload: false);

      final openPolicyHandler = busy ? null : openPolicy;
      final openTrustHandler = busy ? null : openTrust;
      final refreshHandler = busy ? null : () => run(() async {});
      final netMapRevision = switch (data['revision']) {
        final revision? => '${tr(context, 'NetMap revision')} #$revision',
        _ => null,
      };

      return [
        _CockpitOverviewMetrics(
          managed: managed,
          counts: counts,
          authorization: authorization,
          relay: relay,
          netMapRevision: data['revision'],
          auditCount: audit.length,
          openPolicy: openPolicyHandler,
          openTrust: managed ? openTrustHandler : null,
          refresh: refreshHandler,
        ),
        if (isDesktopConsole(context))
          TopologyPreview(
            topology,
            desktopMetadata: [
              if (netMapRevision != null)
                CockpitStatusPill(
                  label: netMapRevision,
                  tone: PillTone.neutral,
                  compact: true,
                ),
              if (updated != null)
                Text(
                  '${tr(context, 'Updated')} $updated',
                  style: Theme.of(context).textTheme.bodySmall,
                ),
            ],
          )
        else
          Card(
            child: Padding(
              padding: const EdgeInsets.all(18),
              child: TopologyPreview(topology),
            ),
          ),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(18),
            child: _RecentActivity(entries: audit),
          ),
        ),
      ];
    },
  );
}

class _CockpitOverviewMetrics extends StatelessWidget {
  const _CockpitOverviewMetrics({
    required this.managed,
    required this.counts,
    required this.authorization,
    required this.relay,
    required this.netMapRevision,
    required this.auditCount,
    required this.openPolicy,
    required this.openTrust,
    required this.refresh,
  });

  final bool managed;
  final Json counts;
  final Json? authorization;
  final Json? relay;
  final Object? netMapRevision;
  final int auditCount;
  final VoidCallback? openPolicy;
  final VoidCallback? openTrust;
  final VoidCallback? refresh;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final members = counts['members'] as int?;
    final online = counts['membersOnline'] as int?;
    final offline = members == null || online == null ? null : members - online;
    final requests = counts['requests'] as int?;
    final keysActive = counts['keysActive'] as int?;
    final relayClients = relay?['clients'] as int?;
    final relayFrames = relay?['frames'] as int?;
    final expired = authorization?['expired'];
    final authTone = switch (expired) {
      true => PillTone.danger,
      false => PillTone.ok,
      _ => PillTone.neutral,
    };
    final authLabel = switch (expired) {
      true => 'Authorization expired',
      false => 'Authorization active',
      _ => 'No signed policy',
    };
    final versionText = authorization?['version'] != null
        ? 'v${authorization!['version']}'
        : '—';
    final expiryText = localTimestamp(context, authorization?['expiresAt']);

    final kpis = <Widget>[
      CockpitKpiCard(
        icon: Icons.verified_user_outlined,
        label: tr(context, 'Authorization'),
        value: versionText,
        tone: authTone,
        badge: CockpitStatusPill(
          label: tr(context, authLabel),
          tone: authTone,
          dot: true,
          compact: true,
        ),
        subtitle: expiryText != null
            ? '${tr(context, 'Expires')} · $expiryText'
            : tr(context, 'Policy version'),
      ),
      CockpitKpiCard(
        icon: Icons.hub_outlined,
        label: tr(context, 'Online devices'),
        value: '${online ?? '—'} / ${members ?? '—'}',
        tone: (online ?? 0) > 0 ? PillTone.ok : PillTone.neutral,
        badge: offline != null && members != 0
            ? CockpitStatusPill(
                label: offline == 0
                    ? tr(context, 'Online')
                    : '$offline ${tr(context, 'offline nodes')}',
                tone: offline == 0 ? PillTone.ok : PillTone.warn,
                compact: true,
              )
            : null,
        subtitle: online == null
            ? null
            : '$online ${tr(context, 'online nodes')}',
      ),
      CockpitKpiCard(
        icon: Icons.swap_horiz_rounded,
        label: tr(context, 'Center relay'),
        value: _formattedBytes(relay?['bytes']),
        tone: PillTone.info,
        accentColor: p.indigo,
        subtitle:
            '${relayClients ?? '—'} ${tr(context, 'Connected relay clients')} · ${relayFrames ?? '—'} ${tr(context, 'frames forwarded')}',
      ),
      if (managed)
        CockpitKpiCard(
          icon: Icons.how_to_reg_outlined,
          label: tr(context, 'Pending requests'),
          value: '${requests ?? '—'}',
          tone: (requests ?? 0) > 0 ? PillTone.warn : PillTone.neutral,
          badge: (requests ?? 0) > 0
              ? CockpitStatusPill(
                  label: tr(context, 'Needs review'),
                  tone: PillTone.warn,
                  compact: true,
                )
              : null,
          subtitle: tr(context, 'Pending device enrollment requests'),
        )
      else
        CockpitKpiCard(
          icon: Icons.layers_outlined,
          label: tr(context, 'NetMap revision'),
          value: netMapRevision == null ? '—' : '#$netMapRevision',
          tone: PillTone.info,
          subtitle: tr(context, 'Signed map snapshot revision'),
        ),
      if (managed)
        CockpitKpiCard(
          icon: Icons.vpn_key_outlined,
          label: tr(context, 'Active enrollment codes'),
          value: '${keysActive ?? '—'}',
          tone: PillTone.neutral,
          subtitle: tr(context, 'Reusable or one-time join keys'),
        )
      else
        CockpitKpiCard(
          icon: Icons.fact_check_outlined,
          label: tr(context, 'Recent activity'),
          value: '$auditCount',
          tone: PillTone.neutral,
          subtitle: tr(context, 'Latest center audit events'),
        ),
    ];

    return LayoutBuilder(
      builder: (context, constraints) {
        final w = constraints.maxWidth;
        // Wide desktop: 5 KPI cards in 1 crisp row + full-width command strip
        if (w >= 1160) {
          return Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            spacing: 12,
            children: [
              IntrinsicHeight(
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  spacing: 12,
                  children: [for (final kpi in kpis) Expanded(child: kpi)],
                ),
              ),
              _NetworkCommandCard(
                managed: managed,
                compactTile: false,
                openPolicy: openPolicy,
                openTrust: openTrust,
                refresh: refresh,
              ),
            ],
          );
        }

        // Medium desktop (720..1159): 3×2 zero-hole grid! Command card slots into cell #6.
        if (w >= 720) {
          final cells = [
            ...kpis,
            _NetworkCommandCard(
              managed: managed,
              compactTile: true,
              openPolicy: openPolicy,
              openTrust: openTrust,
              refresh: refresh,
            ),
          ];
          return Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            spacing: 12,
            children: [
              IntrinsicHeight(
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  spacing: 12,
                  children: [
                    for (var i = 0; i < 3; i++) Expanded(child: cells[i]),
                  ],
                ),
              ),
              IntrinsicHeight(
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  spacing: 12,
                  children: [
                    for (var i = 3; i < 6; i++) Expanded(child: cells[i]),
                  ],
                ),
              ),
            ],
          );
        }

        // Narrow / mobile: 2-column grid (or 1-column on very narrow screens) + full-width command card
        return Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          spacing: 10,
          children: [
            CockpitResponsiveGrid(
              minItemWidth: 165,
              maxColumns: 2,
              spacing: 10,
              children: kpis,
            ),
            _NetworkCommandCard(
              managed: managed,
              compactTile: false,
              openPolicy: openPolicy,
              openTrust: openTrust,
              refresh: refresh,
            ),
          ],
        );
      },
    );
  }
}

class _NetworkCommandCard extends StatelessWidget {
  const _NetworkCommandCard({
    required this.managed,
    required this.compactTile,
    required this.openPolicy,
    required this.openTrust,
    required this.refresh,
  });

  final bool managed;
  final bool compactTile;
  final VoidCallback? openPolicy;
  final VoidCallback? openTrust;
  final VoidCallback? refresh;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final theme = Theme.of(context);
    final modeTitle = tr(
      context,
      managed ? 'Center-managed signing' : 'Read-only center',
    );
    final modeSubtitle = managed
        ? tr(
            context,
            'The center stores the signing key and signs network policy.',
          )
        : tr(context, 'Make network changes on the paired trusted node.');

    if (compactTile) {
      return Card(
        child: Padding(
          padding: const EdgeInsets.fromLTRB(16, 14, 16, 14),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            spacing: 10,
            children: [
              Row(
                spacing: 8,
                children: [
                  Container(
                    width: 28,
                    height: 28,
                    decoration: BoxDecoration(
                      color: p.teal.withValues(alpha: .12),
                      borderRadius: BorderRadius.circular(8),
                    ),
                    child: Icon(
                      managed
                          ? Icons.admin_panel_settings_outlined
                          : Icons.visibility_outlined,
                      size: 16,
                      color: p.teal,
                    ),
                  ),
                  Expanded(
                    child: Text(
                      tr(context, 'Signing mode'),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: theme.textTheme.bodySmall?.copyWith(
                        color: p.muted,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  ),
                ],
              ),
              Text(
                modeTitle,
                style: theme.textTheme.titleSmall?.copyWith(
                  fontWeight: FontWeight.w700,
                ),
              ),
              Wrap(
                spacing: 6,
                runSpacing: 6,
                children: [
                  CockpitActionButton(
                    label: tr(context, 'Active signed policy'),
                    icon: Icons.description_outlined,
                    compact: true,
                    onPressed: openPolicy,
                  ),
                  if (managed && openTrust != null)
                    OutlinedButton(
                      onPressed: openTrust,
                      style: compactCockpitButtonStyle(context),
                      child: Text(tr(context, 'Trust document')),
                    ),
                  IconButton(
                    onPressed: refresh,
                    tooltip: tr(context, 'Refresh'),
                    visualDensity: VisualDensity.compact,
                    icon: const Icon(Icons.refresh_rounded, size: 18),
                  ),
                ],
              ),
            ],
          ),
        ),
      );
    }

    return Card(
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
        child: Wrap(
          alignment: WrapAlignment.spaceBetween,
          crossAxisAlignment: WrapCrossAlignment.center,
          spacing: 14,
          runSpacing: 10,
          children: [
            Wrap(
              spacing: 10,
              runSpacing: 6,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                CockpitStatusPill(
                  label: tr(context, 'Signing mode'),
                  icon: managed
                      ? Icons.admin_panel_settings_outlined
                      : Icons.visibility_outlined,
                  tone: managed ? PillTone.ok : PillTone.info,
                  compact: true,
                ),
                Text(
                  modeTitle,
                  style: theme.textTheme.titleSmall?.copyWith(
                    fontWeight: FontWeight.w700,
                  ),
                ),
                Text(
                  modeSubtitle,
                  style: theme.textTheme.bodySmall?.copyWith(color: p.muted),
                ),
              ],
            ),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                CockpitActionButton(
                  label: tr(context, 'Active signed policy'),
                  icon: Icons.description_outlined,
                  compact: true,
                  onPressed: openPolicy,
                ),
                if (managed && openTrust != null)
                  OutlinedButton.icon(
                    onPressed: openTrust,
                    style: compactCockpitButtonStyle(context),
                    icon: const Icon(Icons.verified_outlined, size: 15),
                    label: Text(tr(context, 'Trust document')),
                  ),
                OutlinedButton.icon(
                  onPressed: refresh,
                  style: compactCockpitButtonStyle(context),
                  icon: const Icon(Icons.refresh_rounded, size: 15),
                  label: Text(tr(context, 'Refresh')),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}

String _formattedBytes(Object? value) {
  if (value is! num || value < 0) return '—';
  var amount = value.toDouble();
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  var unit = 0;
  while (amount >= 1024 && unit < units.length - 1) {
    amount /= 1024;
    unit++;
  }
  return '${amount.toStringAsFixed(unit == 0 ? 0 : 2)} ${units[unit]}';
}

class _RecentActivity extends StatelessWidget {
  const _RecentActivity({required this.entries});
  final List<Json> entries;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final p = CockpitPalette.of(context);
    final metadata = theme.textTheme.bodySmall?.copyWith(color: p.muted);
    return LayoutBuilder(
      builder: (context, size) {
        final scale = MediaQuery.textScalerOf(context).scale(13) / 13;
        final table = size.maxWidth >= 600 * scale;
        return Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          spacing: 10,
          children: [
            CockpitPanelHeader(
              icon: Icons.history_rounded,
              title: 'Recent activity',
              trailing: CockpitStatusPill(
                label: '${entries.length}',
                tone: PillTone.neutral,
                compact: true,
              ),
            ),
            if (entries.isEmpty)
              const EmptyState(
                icon: Icons.history_rounded,
                message: 'No recent activity',
              )
            else ...[
              if (table)
                _ActivityColumns(
                  time: Text(tr(context, 'Time'), style: metadata),
                  result: Text(tr(context, 'Result'), style: metadata),
                  event: Text(tr(context, 'Event'), style: metadata),
                ),
              for (final entry in entries.take(6)) ...[
                const Divider(height: 1),
                _ActivityColumns(
                  time: Text(
                    localTimestamp(context, entry['at']) ?? '—',
                    style: metadata?.copyWith(
                      fontFeatures: const [FontFeature.tabularFigures()],
                    ),
                  ),
                  result: Align(
                    alignment: AlignmentDirectional.centerStart,
                    child: CockpitStatusPill(
                      label: _auditResult(context, entry['result']),
                      tone: entry['result'] == 'failure'
                          ? PillTone.danger
                          : PillTone.ok,
                      dot: true,
                      compact: true,
                    ),
                  ),
                  event: Text(
                    auditLabel(context, entry['action']),
                    style: theme.textTheme.titleSmall,
                  ),
                  table: table,
                ),
              ],
            ],
          ],
        );
      },
    );
  }
}

class _ActivityColumns extends StatelessWidget {
  const _ActivityColumns({
    required this.event,
    required this.time,
    required this.result,
    this.table = true,
  });

  final Widget event;
  final Widget time;
  final Widget result;
  final bool table;

  @override
  Widget build(BuildContext context) => Padding(
    padding: const EdgeInsets.symmetric(vertical: 9),
    child: table
        ? Row(
            children: [
              Expanded(flex: 4, child: event),
              Expanded(flex: 2, child: time),
              Expanded(child: result),
            ],
          )
        : Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            spacing: 6,
            children: [
              event,
              Wrap(
                spacing: 12,
                runSpacing: 4,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [time, result],
              ),
            ],
          ),
  );
}

String auditLabel(BuildContext context, Object? action) =>
    tr(context, switch (action) {
      'login' => 'Administrator sign-in',
      'logout' => 'Administrator sign-out',
      'authorization.managed_publish' => 'Signed policy published',
      'authorization.managed_renew' => 'Authorization renewed',
      'owner.bind_managed' => 'Center-managed signing enabled',
      'trust.download' => 'Trust document retrieved',
      'key.create' => 'Enrollment code created',
      'key.revoke' => 'Enrollment code revoked',
      'password.change' => 'Administrator password changed',
      'draft.create' => 'Policy draft created',
      'draft.update' => 'Policy draft updated',
      'draft.delete' => 'Policy draft deleted',
      _ => '${action ?? '—'}',
    });

String _auditResult(BuildContext context, Object? result) =>
    tr(context, switch (result) {
      'success' => 'Success',
      'failure' => 'Failed',
      _ => '${result ?? '—'}',
    });
