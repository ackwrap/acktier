import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart' show Json;
import '../services/local_node.dart' show decentralizedInfo;
import '../services/node_backend.dart' show LocalNodeBackend, MobileNodeBackend;
import 'cockpit_widgets.dart';
import 'p2p_mesh_dialogs.dart';
import 'shared.dart';
import 'theme.dart';

/// Adapts a [MobileNodeBackend] RPC channel to the P2P subset of
/// [LocalNodeBackend] so mobile and desktop share the same [DecentralizedMeshCard].
class MobileP2pLocalNodeBackend extends LocalNodeBackend {
  const MobileP2pLocalNodeBackend(this.bridge);

  final MobileNodeBackend bridge;

  Future<Json> _rpcJson(String action, [Json payload = const {}]) async {
    final reply = await bridge.rpc(action, payload);
    if (reply.data is Json) return reply.data as Json;
    if (reply.status is Json) {
      final info = decentralizedInfo(reply.status);
      if (info != null) return info;
      return reply.status!;
    }
    return const {};
  }

  @override
  Future<Json> status() async => await bridge.invokeStatus('status') ?? const {};

  @override
  Future<Json> p2pStatus() => _rpcJson('p2pStatus');

  @override
  Future<Json> p2pInit(Json body) => _rpcJson('p2pInit', body);

  @override
  Future<Json> p2pInvite(Json body) => _rpcJson('p2pInvite', body);

  @override
  Future<Json> p2pJoin(Json body) => _rpcJson('p2pJoin', body);

  @override
  Future<Json> p2pApprove(String nodeKey) =>
      _rpcJson('p2pApprove', {'nodeKey': nodeKey.trim()});

  @override
  Future<Json> p2pRevoke(String nodeKey) =>
      _rpcJson('p2pRevoke', {'nodeKey': nodeKey.trim()});

  @override
  Future<Json> p2pRecoveryExport(String passphrase) =>
      _rpcJson('p2pRecoveryExport', {'passphrase': passphrase});

  @override
  Future<Json> p2pRecoveryImport(Json body) =>
      _rpcJson('p2pRecoveryImport', body);
}

/// Zero-Center Decentralized Mesh (IPv6-First P2P) management card.
///
/// Accessible even before enrolling to any Center server so zero-VPS users
/// can create, join, invite, approve, or recover a decentralized mesh immediately.
class DecentralizedMeshCard extends StatefulWidget {
  const DecentralizedMeshCard({
    super.key,
    required this.backend,
    this.status,
    this.initialHostname = '',
    this.busy = false,
    this.onStatusChanged,
  });

  final LocalNodeBackend backend;
  final Json? status;
  final String initialHostname;
  final bool busy;
  final VoidCallback? onStatusChanged;

  @override
  State<DecentralizedMeshCard> createState() => _DecentralizedMeshCardState();
}

class _DecentralizedMeshCardState extends State<DecentralizedMeshCard> {
  Json? _p2pOverride;
  bool _actionBusy = false;
  Object? _error;

  Json? get _p2p => _p2pOverride ?? decentralizedInfo(widget.status);
  bool get _isBusy => widget.busy || _actionBusy;

  @override
  void didUpdateWidget(DecentralizedMeshCard oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.backend != widget.backend) {
      _p2pOverride = null;
      _error = null;
    } else if (oldWidget.status != widget.status &&
        decentralizedInfo(widget.status) != null) {
      _p2pOverride = null;
    }
  }

  Future<void> _runP2p(
    Future<Json> Function() task, {
    String? notice,
    String Function(Json result)? noticeBuilder,
  }) async {
    if (_isBusy) return;
    setState(() {
      _actionBusy = true;
      _error = null;
    });
    try {
      final updated = await task();
      if (!mounted) return;
      setState(() => _p2pOverride = updated);
      widget.onStatusChanged?.call();
      final msg = noticeBuilder != null ? noticeBuilder(updated) : notice;
      if (msg != null && msg.isNotEmpty) {
        showNotice(context, msg);
      }
    } catch (error) {
      if (mounted) {
        setState(() => _error = error);
        showNotice(context, describeFailure(context, error));
      }
    } finally {
      if (mounted) setState(() => _actionBusy = false);
    }
  }

  Future<void> _handleInit() async {
    final req = await showP2pInitDialog(
      context,
      initialHostname: widget.initialHostname,
    );
    if (req == null || !mounted) return;
    await _runP2p(
      () => widget.backend.p2pInit(req),
      notice: 'Decentralized network created',
    );
  }

  Future<void> _handleJoin() async {
    final req = await showP2pJoinDialog(
      context,
      initialHostname: widget.initialHostname,
    );
    if (req == null || !mounted) return;
    await _runP2p(
      () => widget.backend.p2pJoin(req),
      noticeBuilder: (res) => res['pendingApproval'] == true
          ? 'Join request submitted — waiting for admin approval'
          : 'Joined decentralized network',
    );
  }

  Future<void> _handleInvite() =>
      showP2pInviteDialog(context, widget.backend.p2pInvite);

  Future<void> _handleApprove(String nodeKey) => _runP2p(
    () => widget.backend.p2pApprove(nodeKey),
    notice: 'Join request approved',
  );

  Future<void> _handleRevoke(String nodeKey) => _runP2p(
    () => widget.backend.p2pRevoke(nodeKey),
    notice: 'Node revoked from decentralized network',
  );

  Future<void> _handleExportRecovery() =>
      showP2pRecoveryExportDialog(context, widget.backend.p2pRecoveryExport);

  Future<void> _handleImportRecovery() async {
    final req = await showP2pRecoveryImportDialog(
      context,
      initialHostname: widget.initialHostname,
    );
    if (req == null || !mounted) return;
    await _runP2p(
      () => widget.backend.p2pRecoveryImport(req),
      notice: 'Admin identity restored from recovery backup',
    );
  }

  Future<void> _handleRefresh() => _runP2p(() => widget.backend.p2pStatus());

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final p2p = _p2p;
    final enabled = p2p?['enabled'] == true;
    final isAdmin = enabled && p2p?['isAdmin'] == true;
    final pendingApproval = enabled && p2p?['pendingApproval'] == true;
    final networkId = '${p2p?['networkId'] ?? ''}'.trim();
    final policyVersion = (p2p?['policyVersion'] as num?)?.toInt() ?? 0;
    final pendingJoins = (p2p?['pendingJoins'] as List? ?? const [])
        .whereType<Json>()
        .toList(growable: false);
    final relays = (p2p?['relays'] as List? ?? const [])
        .map((e) => '$e'.trim())
        .where((e) => e.isNotEmpty)
        .toList(growable: false);

    final (pillLabel, pillTone) = switch ((enabled, pendingApproval, isAdmin)) {
      (true, true, _) => ('Pending approval', PillTone.warn),
      (true, false, true) => ('Admin', PillTone.ok),
      (true, false, false) => ('Member', PillTone.info),
      _ => ('Not configured', PillTone.neutral),
    };

    return CockpitSectionCard(
      padding: const EdgeInsets.all(20),
      spacing: 12,
      icon: Icons.hub_outlined,
      title: 'Decentralized Mesh (Zero-Center)',
      subtitle: 'IPv6-first peer-to-peer mesh without a central server.',
      trailing: Row(
        mainAxisSize: MainAxisSize.min,
        spacing: 6,
        children: [
          CockpitStatusPill(
            label: tr(context, pillLabel),
            tone: pillTone,
            dot: enabled,
            compact: true,
          ),
          IconButton(
            onPressed: _isBusy ? null : _handleRefresh,
            tooltip: tr(context, 'Refresh'),
            visualDensity: VisualDensity.compact,
            icon: const Icon(Icons.refresh_rounded, size: 18),
          ),
        ],
      ),
      children: [
        if (_actionBusy) const LinearProgressIndicator(),
        if (_error case final error?) FailureText(error),
        if (!enabled) ...[
          CockpitNoticeBanner(
            tone: PillTone.info,
            message: tr(
              context,
              'Create a zero-center network on this device or join an existing one with an acktier-p2p://v1/... invite URI — no VPS or center server required.',
            ),
          ),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              CockpitActionButton(
                label: tr(context, 'Create network'),
                icon: Icons.add_circle_outline_rounded,
                onPressed: _isBusy ? null : _handleInit,
              ),
              OutlinedButton.icon(
                onPressed: _isBusy ? null : _handleJoin,
                style: compactCockpitButtonStyle(context),
                icon: const Icon(Icons.link_rounded, size: 16),
                label: Text(tr(context, 'Join via invite')),
              ),
              OutlinedButton.icon(
                onPressed: _isBusy ? null : _handleImportRecovery,
                style: compactCockpitButtonStyle(context),
                icon: const Icon(Icons.restore_rounded, size: 16),
                label: Text(tr(context, 'Restore from recovery')),
              ),
            ],
          ),
        ] else ...[
          if (pendingApproval)
            CockpitNoticeBanner(
              tone: PillTone.warn,
              message: tr(
                context,
                'This node joined the decentralized mesh and is waiting for the network admin to approve it.',
              ),
            ),
          CockpitInsetBox(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 8,
              children: [
                CockpitMetaRow(
                  label: 'Network ID',
                  value: networkId.isEmpty ? '—' : networkId,
                  monospace: true,
                  copyable: networkId.isNotEmpty,
                ),
                CockpitMetaRow(
                  label: 'Role',
                  value: tr(context, isAdmin ? 'Admin' : 'Member'),
                  divider: true,
                ),
                CockpitMetaRow(
                  label: 'Policy version',
                  value: policyVersion > 0 ? 'v$policyVersion' : '—',
                  monospace: true,
                  divider: true,
                ),
                CockpitMetaRow(
                  label: 'Custom relays',
                  value: relays.isEmpty
                      ? tr(context, 'None (direct / peer relay)')
                      : relays.join(', '),
                  monospace: relays.isNotEmpty,
                  divider: true,
                ),
              ],
            ),
          ),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              if (isAdmin) ...[
                CockpitActionButton(
                  label: tr(context, 'Generate invite'),
                  icon: Icons.qr_code_2_rounded,
                  onPressed: _isBusy ? null : _handleInvite,
                ),
                OutlinedButton.icon(
                  onPressed: _isBusy ? null : _handleExportRecovery,
                  style: compactCockpitButtonStyle(context),
                  icon: const Icon(Icons.shield_outlined, size: 16),
                  label: Text(tr(context, 'Export recovery')),
                ),
              ],
              OutlinedButton.icon(
                onPressed: _isBusy ? null : _handleImportRecovery,
                style: compactCockpitButtonStyle(context),
                icon: const Icon(Icons.restore_rounded, size: 16),
                label: Text(tr(context, 'Restore from recovery')),
              ),
              if (!isAdmin) ...[
                OutlinedButton.icon(
                  onPressed: _isBusy ? null : _handleJoin,
                  style: compactCockpitButtonStyle(context),
                  icon: const Icon(Icons.link_rounded, size: 16),
                  label: Text(tr(context, 'Join via invite')),
                ),
                OutlinedButton.icon(
                  onPressed: _isBusy ? null : _handleInit,
                  style: compactCockpitButtonStyle(context),
                  icon: const Icon(Icons.add_circle_outline_rounded, size: 16),
                  label: Text(tr(context, 'Create network')),
                ),
              ],
            ],
          ),
          if (isAdmin) _buildPendingJoinsSection(context, p, pendingJoins),
        ],
      ],
    );
  }

  Widget _buildPendingJoinsSection(
    BuildContext context,
    CockpitPalette p,
    List<Json> pendingJoins,
  ) => CockpitInsetBox(
    tone: pendingJoins.isNotEmpty ? PillTone.warn : PillTone.neutral,
    child: Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: 8,
      children: [
        Row(
          spacing: 8,
          children: [
            Icon(
              Icons.how_to_reg_outlined,
              size: 16,
              color: pendingJoins.isNotEmpty ? p.warn : p.muted,
            ),
            Expanded(
              child: Text(
                tr(context, 'Pending join requests'),
                style: Theme.of(
                  context,
                ).textTheme.titleSmall?.copyWith(fontWeight: FontWeight.w700),
              ),
            ),
            CockpitStatusPill(
              label: '${pendingJoins.length}',
              tone: pendingJoins.isNotEmpty ? PillTone.warn : PillTone.neutral,
              compact: true,
            ),
          ],
        ),
        if (pendingJoins.isEmpty)
          Text(
            tr(context, 'No pending join requests'),
            style: Theme.of(
              context,
            ).textTheme.bodySmall?.copyWith(color: p.muted),
          )
        else
          for (final item in pendingJoins) ...[
            Divider(height: 1, color: p.border),
            _PendingJoinRow(
              item: item,
              busy: _isBusy,
              onApprove: () => _handleApprove('${item['nodeKey'] ?? ''}'),
              onRevoke: () => _handleRevoke('${item['nodeKey'] ?? ''}'),
            ),
          ],
      ],
    ),
  );
}

class _PendingJoinRow extends StatelessWidget {
  const _PendingJoinRow({
    required this.item,
    required this.busy,
    required this.onApprove,
    required this.onRevoke,
  });

  final Json item;
  final bool busy;
  final VoidCallback onApprove;
  final VoidCallback onRevoke;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final hostname = '${item['hostname'] ?? ''}'.trim();
    final nodeKey = '${item['nodeKey'] ?? ''}'.trim();
    final requestedAt = '${item['requestedAt'] ?? ''}'.trim();

    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: Wrap(
        alignment: WrapAlignment.spaceBetween,
        crossAxisAlignment: WrapCrossAlignment.center,
        spacing: 10,
        runSpacing: 8,
        children: [
          ConstrainedBox(
            constraints: const BoxConstraints(minWidth: 180, maxWidth: 420),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              spacing: 2,
              children: [
                Text(
                  hostname.isEmpty ? '—' : hostname,
                  style: Theme.of(
                    context,
                  ).textTheme.bodyMedium?.copyWith(fontWeight: FontWeight.w700),
                ),
                if (nodeKey.isNotEmpty)
                  SelectableText(
                    nodeKey,
                    style: Theme.of(context).textTheme.bodySmall?.copyWith(
                      fontFamily: 'monospace',
                      fontSize: 11.5,
                      color: p.muted,
                    ),
                  ),
                if (requestedAt.isNotEmpty)
                  Text(
                    '${tr(context, 'Requested at')}: $requestedAt',
                    style: Theme.of(context).textTheme.bodySmall?.copyWith(
                      fontSize: 11.5,
                      color: p.muted,
                    ),
                  ),
              ],
            ),
          ),
          Wrap(
            spacing: 6,
            runSpacing: 6,
            children: [
              CockpitActionButton(
                label: tr(context, 'Approve'),
                icon: Icons.check_rounded,
                compact: true,
                onPressed: busy || nodeKey.isEmpty ? null : onApprove,
              ),
              OutlinedButton(
                onPressed: busy || nodeKey.isEmpty ? null : onRevoke,
                style: compactCockpitButtonStyle(context).copyWith(
                  foregroundColor: WidgetStatePropertyAll(p.danger),
                ),
                child: Text(tr(context, 'Revoke')),
              ),
            ],
          ),
        ],
      ),
    );
  }
}
