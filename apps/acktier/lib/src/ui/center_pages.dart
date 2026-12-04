import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import '../services/managed.dart';
import 'cockpit_controls.dart';
import 'cockpit_widgets.dart';
import 'device_labels.dart';
import 'enrollment.dart';
import 'managed_policy.dart';
import 'navigation.dart';
import 'overview.dart';
import 'settings_sheet.dart';
import 'shared.dart';
import 'theme.dart';

class CenterConsole extends StatelessWidget {
  const CenterConsole({
    super.key,
    required this.client,
    required this.session,
    required this.signOut,
  });

  final CenterClient client;
  final CenterSession session;
  final VoidCallback signOut;

  @override
  Widget build(BuildContext context) {
    final managed = ManagedNetwork(client);
    final desktop = isDesktopConsole(context);
    final p = CockpitPalette.of(context);
    final width = MediaQuery.sizeOf(context).width;

    return AdaptiveNavigation(
      title: 'Center administration',
      connectedHost: client.origin.authority,
      quickDestination: session.managed ? 'Enrollment' : null,
      actions: [
        IconButton(
          onPressed: () => showCenterSettingsDialog(
            context,
            client: client,
            session: session,
            signOut: signOut,
          ),
          tooltip: tr(context, 'Settings & security'),
          icon: const Icon(Icons.tune_rounded, size: 20),
        ),
        if (desktop && width >= 720)
          OutlinedButton(
            onPressed: signOut,
            style: OutlinedButton.styleFrom(
              foregroundColor: p.danger,
              backgroundColor: p.dangerSoft.withValues(alpha: .55),
              side: BorderSide(color: p.danger.withValues(alpha: .42)),
            ).merge(compactCockpitButtonStyle(context)),
            child: Text(tr(context, 'Sign out')),
          )
        else
          IconButton(
            onPressed: signOut,
            tooltip: tr(context, 'Sign out'),
            icon: const Icon(Icons.logout_rounded, size: 20),
          ),
      ],
      destinations: [
        AppDestination(
          'Overview',
          Icons.dashboard_outlined,
          CenterOverview(client, session),
        ),
        if (session.managed) ...[
          AppDestination(
            'Devices',
            Icons.devices_outlined,
            _Devices(managed),
            desktopTitle: 'Nodes',
          ),
          AppDestination(
            'Enrollment',
            Icons.key_outlined,
            EnrollmentPage(
              list: () async => rows(await client.call('GET', '/keys')),
              create: (label, hours, reusable) async => await client.call(
                'POST',
                '/keys',
                body: {'label': label, 'ttlHours': hours, 'reusable': reusable},
              ) as Json,
              createDirect: (label, hours) async => await client.call(
                'POST',
                '/keys',
                body: {'label': label, 'ttlHours': hours, 'direct': true},
              ) as Json,
              revoke: (id) async {
                await client.call(
                  'POST',
                  '/keys/${Uri.encodeComponent(id)}/revoke',
                );
              },
              joinServerHint:
                  '${client.origin.scheme}://${client.origin.host}:8443',
            ),
          ),
          AppDestination(
            'Policy',
            Icons.policy_outlined,
            ManagedPolicyPage(managed),
            desktopTitle: 'Policy and ACL',
          ),
        ],
        AppDestination(
          'Audit',
          Icons.fact_check_outlined,
          _AuditPage(client: client),
          desktopTitle: 'Audit log',
        ),
      ],
    );
  }
}

class _Devices extends StatelessWidget {
  const _Devices(this.api);
  final ManagedNetwork api;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final desktop = isDesktopConsole(context);
    return DefaultTabController(
      length: 2,
      child: Column(
        children: [
          DecoratedBox(
            decoration: BoxDecoration(
              color: p.card,
              border: Border(bottom: BorderSide(color: p.border)),
            ),
            child: Center(
              child: ConstrainedBox(
                constraints: BoxConstraints(
                  maxWidth: desktop ? desktopContentWidth : 1280,
                ),
                child: Padding(
                  padding: EdgeInsets.symmetric(
                    horizontal: MediaQuery.sizeOf(context).width >= 800
                        ? (desktop ? desktopGutter : 24)
                        : 14,
                  ),
                  child: LayoutBuilder(
                    builder: (context, box) {
                      final scroll =
                          box.maxWidth >= 540 ||
                          MediaQuery.textScalerOf(context).scale(15) > 18;
                      return TabBar(
                        isScrollable: scroll,
                        tabAlignment: scroll
                            ? TabAlignment.start
                            : TabAlignment.fill,
                        tabs: [
                          Tab(text: tr(context, 'Pending requests')),
                          Tab(text: tr(context, 'Registered devices')),
                        ],
                      );
                    },
                  ),
                ),
              ),
            ),
          ),
          Expanded(
            child: TabBarView(
              children: [
                _DeviceList(
                  title: 'Pending requests',
                  api: api,
                  path: '/requests',
                  remove: false,
                ),
                _DeviceList(
                  title: 'Registered devices',
                  api: api,
                  path: '/nodes',
                  remove: true,
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class _DeviceList extends StatefulWidget {
  const _DeviceList({
    required this.title,
    required this.api,
    required this.path,
    required this.remove,
  });

  final String title;
  final ManagedNetwork api;
  final String path;
  final bool remove;

  @override
  State<_DeviceList> createState() => _DeviceListState();
}

class _DeviceListState extends State<_DeviceList> {
  int _page = 1;
  String _query = '';
  static const _size = 25;

  @override
  Widget build(BuildContext context) => DataPage<Json>(
    key: ValueKey('${widget.path}-$_page'),
    title: widget.title,
    load: () async => await widget.api.client.call(
      'GET',
      widget.path,
      query: {'page': '$_page', 'size': '$_size'},
    ) as Json,
    builder: (context, value, run, busy) {
      final entries = rows(value);
      final total = value['total'] as int? ?? entries.length;
      final q = _query.trim().toLowerCase();
      final filtered = q.isEmpty
          ? entries
          : entries
                .where((node) {
                  final hay =
                      '${node['name'] ?? ''} ${node['hostname'] ?? ''} ${node['ipv4'] ?? ''} ${node['nodeKey'] ?? ''} ${node['status'] ?? ''}'
                          .toLowerCase();
                  return hay.contains(q);
                })
                .toList(growable: false);

      return [
        Wrap(
          alignment: WrapAlignment.spaceBetween,
          crossAxisAlignment: WrapCrossAlignment.center,
          spacing: 12,
          runSpacing: 8,
          children: [
            Wrap(
              spacing: 8,
              runSpacing: 6,
              children: [
                CockpitStatusPill(
                  label: '${tr(context, 'Total')}: $total',
                  tone: PillTone.neutral,
                  compact: true,
                ),
                if (widget.remove)
                  CockpitStatusPill(
                    label:
                        '${tr(context, 'Online')}: ${entries.where((n) => n['online'] == true).length}',
                    tone: PillTone.ok,
                    dot: true,
                    compact: true,
                  ),
              ],
            ),
            CockpitSearchField(
              value: _query,
              hint: 'Search by name or address',
              width: 240,
              onChanged: (v) => setState(() => _query = v),
            ),
          ],
        ),
        if (filtered.isEmpty)
          const EmptyState(icon: Icons.devices_outlined)
        else
          Column(
            children: [
              for (final node in filtered) _buildTile(context, node, run, busy),
            ],
          ),
        if (total > _size || _page > 1)
          ButtonRow(
            children: [
              OutlinedButton(
                onPressed: busy || _page == 1
                    ? null
                    : () => setState(() => _page--),
                child: Text(tr(context, 'Previous')),
              ),
              OutlinedButton(
                onPressed: busy || _page * _size >= total
                    ? null
                    : () => setState(() => _page++),
                child: Text(tr(context, 'Next')),
              ),
            ],
          ),
      ];
    },
  );

  Widget _buildTile(BuildContext context, Json node, RunTask run, bool busy) {
    final action = widget.remove ? 'Remove in new draft' : 'Add to new draft';
    final status =
        '${node['status'] ?? (widget.remove ? 'member' : 'pending')}';
    final online = node['online'] == true;
    final badge = widget.remove
        ? CockpitStatusPill(
            label: online ? tr(context, 'Online') : status,
            tone: online
                ? PillTone.ok
                : (status == 'member' ? PillTone.info : PillTone.neutral),
            dot: online,
            compact: true,
          )
        : CockpitStatusPill(
            label: tr(context, 'Pending'),
            tone: PillTone.warn,
            dot: true,
            compact: true,
          );

    return RecordTile(
      title: deviceNameWithAlias(
        node,
        '${node['name'] ?? node['hostname'] ?? node['nodeKey']}',
      ),
      subtitle: '${node['ipv4'] ?? node['nodeKey']}',
      icon: Icons.devices_outlined,
      trailingBadge: badge,
      record: node,
      action: widget.remove && node['status'] != 'member'
          ? null
          : OutlinedButton.icon(
              onPressed: busy
                  ? null
                  : () => run(() async {
                      if (!await confirm(
                        context,
                        action,
                        detail: 'Review and publish the draft for the device change to take effect.',
                      )) {
                        return;
                      }
                      final draft = await widget.api.stageDevice(
                        node,
                        remove: widget.remove,
                      );
                      if (context.mounted) {
                        await reviewDraft(context, widget.api, draft);
                      }
                    }),
              icon: Icon(
                widget.remove
                    ? Icons.person_remove_outlined
                    : Icons.person_add_alt_1_outlined,
                size: 16,
              ),
              label: Text(tr(context, action)),
            ),
    );
  }
}

class _AuditPage extends StatefulWidget {
  const _AuditPage({required this.client});
  final CenterClient client;

  @override
  State<_AuditPage> createState() => _AuditPageState();
}

class _AuditPageState extends State<_AuditPage> {
  int _page = 1;
  String _query = '';
  String _resultFilter = 'all';
  static const _size = 25;

  @override
  Widget build(BuildContext context) => DataPage<Json>(
    key: ValueKey('audit-$_page'),
    title: 'Audit',
    desktopPanel: false,
    load: () async => await widget.client.call(
      'GET',
      '/audit',
      query: {'page': '$_page', 'size': '$_size'},
    ) as Json,
    builder: (context, value, run, busy) {
      final entries = rows(value);
      final total = value['total'] as int? ?? entries.length;
      final successCount = entries
          .where((e) => e['result'] == 'success')
          .length;
      final failureCount = entries
          .where((e) => e['result'] == 'failure')
          .length;

      final q = _query.trim().toLowerCase();
      final filtered = entries
          .where((row) {
            if (_resultFilter != 'all' && row['result'] != _resultFilter) {
              return false;
            }
            if (q.isEmpty) return true;
            final hay =
                '${row['action'] ?? ''} ${auditLabel(context, row['action'])} ${row['actor'] ?? ''} ${row['result'] ?? ''}'
                    .toLowerCase();
            return hay.contains(q);
          })
          .toList(growable: false);

      return [
        CockpitResponsiveGrid(
          minItemWidth: 185,
          maxColumns: 4,
          children: [
            CockpitKpiCard(
              icon: Icons.fact_check_outlined,
              label: tr(context, 'Total'),
              value: '$total',
              tone: PillTone.info,
            ),
            CockpitKpiCard(
              icon: Icons.check_circle_outline_rounded,
              label: tr(context, 'Success'),
              value: '$successCount',
              tone: PillTone.ok,
            ),
            CockpitKpiCard(
              icon: Icons.error_outline_rounded,
              label: tr(context, 'Failed'),
              value: '$failureCount',
              tone: failureCount > 0 ? PillTone.danger : PillTone.neutral,
            ),
            CockpitKpiCard(
              icon: Icons.menu_book_outlined,
              label: tr(context, 'Page'),
              value: '#$_page',
              tone: PillTone.neutral,
            ),
          ],
        ),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(18),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 12,
              children: [
                Wrap(
                  alignment: WrapAlignment.spaceBetween,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  spacing: 10,
                  runSpacing: 8,
                  children: [
                    CockpitSegmentedBar<String>(
                      compact: true,
                      selected: _resultFilter,
                      options: [
                        (value: 'all', label: tr(context, 'All')),
                        (value: 'success', label: tr(context, 'Success')),
                        (value: 'failure', label: tr(context, 'Failed')),
                      ],
                      onSelected: (next) =>
                          setState(() => _resultFilter = next),
                    ),
                    CockpitSearchField(
                      value: _query,
                      hint: 'Filter audit events',
                      width: 240,
                      onChanged: (v) => setState(() => _query = v),
                    ),
                  ],
                ),
                if (filtered.isEmpty)
                  const EmptyState(icon: Icons.fact_check_outlined)
                else
                  Column(
                    children: [
                      for (final row in filtered)
                        RecordTile(
                          title: auditLabel(context, row['action']),
                          subtitle: localTimestamp(context, row['at']) ?? '—',
                          icon: Icons.fact_check_outlined,
                          trailingBadge: CockpitStatusPill(
                            label: tr(
                              context,
                              row['result'] == 'failure' ? 'Failed' : 'Success',
                            ),
                            tone: row['result'] == 'failure'
                                ? PillTone.danger
                                : PillTone.ok,
                            dot: true,
                            compact: true,
                          ),
                          record: row,
                        ),
                    ],
                  ),
                if (total > _size || _page > 1)
                  ButtonRow(
                    children: [
                      OutlinedButton(
                        onPressed: busy || _page == 1
                            ? null
                            : () => setState(() => _page--),
                        child: Text(tr(context, 'Previous')),
                      ),
                      OutlinedButton(
                        onPressed: busy || _page * _size >= total
                            ? null
                            : () => setState(() => _page++),
                        child: Text(tr(context, 'Next')),
                      ),
                    ],
                  ),
              ],
            ),
          ),
        ),
      ];
    },
  );
}
