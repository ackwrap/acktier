import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import 'cockpit_widgets.dart';
import 'shared.dart';
import 'theme.dart';

typedef CenterClientFactory =
    CenterClient Function(
      Uri origin, {
      required String language,
      void Function()? onSessionExpired,
    });

/// Multi-tenant compatible Center administration console.
///
/// Supports password-only login for single-tenant centers (omitting `username`
/// for strict-JSON backward compatibility), username+password login for
/// multi-tenant RBAC centers, active tenant switching via `X-AckTier-Tenant-ID`,
/// and Super-Admin tenant creation.
class CenterAdminConsole extends StatefulWidget {
  const CenterAdminConsole({
    super.key,
    this.initialUrl = '',
    this.allowInsecureHttp = false,
    this.client,
    this.clientFactory,
    this.onSessionChanged,
  });

  final String initialUrl;
  final bool allowInsecureHttp;
  final CenterClient? client;
  final CenterClientFactory? clientFactory;
  final ValueChanged<CenterSession?>? onSessionChanged;

  @override
  State<CenterAdminConsole> createState() => _CenterAdminConsoleState();
}

class _CenterAdminConsoleState extends State<CenterAdminConsole> {
  final _loginForm = GlobalKey<FormState>();
  late final _url = TextEditingController(
    text: widget.client?.origin.toString() ?? widget.initialUrl,
  );
  final _username = TextEditingController();
  final _password = TextEditingController();

  CenterClient? _ownedClient;
  CenterSession? _session;
  List<CenterTenantSummary> _tenants = const [];
  List<Json> _nodes = const [];
  List<Json> _keys = const [];
  Json? _overview;
  Object? _error;
  bool _busy = false;
  bool _obscurePassword = true;

  CenterClient? get _activeClient => widget.client ?? _ownedClient;

  @override
  void dispose() {
    _ownedClient?.close();
    _url.dispose();
    _username.dispose();
    _password.dispose();
    super.dispose();
  }

  CenterClient _ensureClient(BuildContext context) {
    if (widget.client case final external?) {
      external.language = Localizations.localeOf(context).languageCode;
      return external;
    }
    final origin = centerOrigin(
      _url.text,
      allowInsecureHttp: widget.allowInsecureHttp,
    );
    final lang = Localizations.localeOf(context).languageCode;
    final current = _ownedClient;
    if (current != null && current.origin == origin) {
      current.language = lang;
      return current;
    }
    current?.close();
    final created = (widget.clientFactory ?? CenterClient.new)(
      origin,
      language: lang,
      onSessionExpired: _handleSessionExpired,
    );
    _ownedClient = created;
    return created;
  }

  void _handleSessionExpired() {
    if (!mounted) return;
    setState(() {
      _session = null;
      _tenants = const [];
      _nodes = const [];
      _keys = const [];
      _overview = null;
      _error = const AppFailure('unauthenticated');
    });
    widget.onSessionChanged?.call(null);
  }

  Future<void> _signIn() async {
    if (_busy || !(_loginForm.currentState?.validate() ?? false)) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final client = _ensureClient(context);
      final session = await client.login(
        _password.text,
        username: _username.text,
      );
      if (!mounted) return;
      _password.clear();
      if (!session.authenticated) {
        setState(() {
          _session = null;
          _error = const AppFailure('unauthenticated');
        });
        widget.onSessionChanged?.call(null);
        return;
      }
      await _loadWorkspace(client, session);
    } on Object catch (error) {
      if (mounted) setState(() => _error = error);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _loadWorkspace(
    CenterClient client,
    CenterSession session,
  ) async {
    var tenants = session.tenants;
    if (session.isSuperAdmin && session.multiTenant && tenants.isEmpty) {
      try {
        tenants = await client.listTenants();
      } on Object {
        // Keep session-provided tenants if /tenants is unavailable.
      }
    }
    Json? overview;
    List<Json> nodes = const [];
    List<Json> keys = const [];
    if (!session.needsSetup) {
      try {
        final rawOverview = await client.call('GET', '/overview');
        if (rawOverview is Json) overview = rawOverview;
      } on Object {
        // Older or restricted centers may omit /overview.
      }
      try {
        nodes = rows(await client.call('GET', '/nodes'));
      } on Object {
        nodes = const [];
      }
      try {
        keys = rows(await client.call('GET', '/keys'));
      } on Object {
        keys = const [];
      }
    }
    if (!mounted) return;
    setState(() {
      _session = session;
      _tenants = tenants;
      _overview = overview;
      _nodes = nodes;
      _keys = keys;
      _error = null;
    });
    widget.onSessionChanged?.call(session);
  }

  Future<void> _refresh() async {
    final client = _activeClient;
    if (_busy || client == null) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final session = await client.session();
      if (!mounted) return;
      if (!session.authenticated) {
        _handleSessionExpired();
        return;
      }
      await _loadWorkspace(client, session);
    } on Object catch (error) {
      if (mounted) setState(() => _error = error);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _switchTenant(String? tenantId) async {
    final client = _activeClient;
    if (_busy || client == null || tenantId == null || tenantId.isEmpty) return;
    if (tenantId == _selectedTenantId) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      client.activeTenantId = tenantId;
      final session = await client.session();
      if (!mounted) return;
      if (!session.authenticated) {
        _handleSessionExpired();
        return;
      }
      await _loadWorkspace(client, session);
      if (mounted) showNotice(context, tr(context, 'Switched active tenant'));
    } on Object catch (error) {
      if (mounted) setState(() => _error = error);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _signOut() async {
    final client = _activeClient;
    if (_busy || client == null) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await client.logout();
    } on Object {
      // Clear local session state even if logout call fails.
    } finally {
      if (mounted) {
        setState(() {
          _busy = false;
          _session = null;
          _tenants = const [];
          _nodes = const [];
          _keys = const [];
          _overview = null;
        });
        widget.onSessionChanged?.call(null);
      }
    }
  }

  Future<void> _openCreateTenantDialog() async {
    final client = _activeClient;
    if (_busy || client == null) return;
    final created = await showDialog<CenterTenantSummary>(
      context: context,
      builder: (_) => _CreateTenantDialog(client: client),
    );
    if (created == null || !mounted) return;
    showNotice(context, tr(context, 'Tenant created'));
    client.activeTenantId = created.id;
    await _refresh();
  }

  String? get _selectedTenantId {
    final session = _session;
    if (session == null || _tenants.isEmpty) return null;
    final candidates = [
      _activeClient?.activeTenantId ?? '',
      session.activeTenantId,
      session.defaultTenantId,
    ];
    for (final candidate in candidates) {
      if (candidate.isEmpty) continue;
      for (final tenant in _tenants) {
        if (tenant.id == candidate || tenant.slug == candidate) {
          return tenant.id;
        }
      }
    }
    return _tenants.first.id;
  }

  String _modeLabel(BuildContext context, SigningMode mode) => switch (mode) {
    SigningMode.managed => tr(context, 'Managed'),
    SigningMode.observer => tr(context, 'Trusted-node observer'),
    SigningMode.unbound || SigningMode.waiting => tr(context, 'Setup required'),
    SigningMode.unknown => tr(context, 'Unknown'),
  };

  Widget _buildLogin(BuildContext context) {
    final showUrlField = widget.client == null;
    return Form(
      key: _loginForm,
      child: CockpitSectionCard(
        icon: Icons.admin_panel_settings_outlined,
        title: 'Center administration',
        subtitle: 'Sign in with your center administrator credentials.',
        children: [
          if (_busy) const LinearProgressIndicator(),
          if (_error case final error?) FailureText(error),
          if (showUrlField)
            CockpitField(
              controller: _url,
              readOnly: _busy,
              monospace: true,
              keyboardType: TextInputType.url,
              textInputAction: TextInputAction.next,
              label: tr(context, 'Center admin URL'),
              hint: 'https://center.example.com:8444',
              prefixIcon: const Icon(Icons.dns_outlined, size: 17),
              validator: (value) {
                final missing = requiredText(context, value);
                if (missing != null) return missing;
                try {
                  centerOrigin(
                    value!,
                    allowInsecureHttp: widget.allowInsecureHttp,
                  );
                  return null;
                } on Object catch (error) {
                  return describeFailure(context, error);
                }
              },
            )
          else
            CockpitInsetBox(
              child: CockpitMetaRow(
                label: 'Center admin URL',
                value: widget.client!.origin.toString(),
                monospace: true,
              ),
            ),
          CockpitField(
            controller: _username,
            readOnly: _busy,
            autocorrect: false,
            enableSuggestions: false,
            textInputAction: TextInputAction.next,
            label: tr(context, 'Username (optional)'),
            hint: tr(context, 'Username (optional for default admin)'),
            helperText: tr(
              context,
              'Leave username blank for single-tenant centers or the default admin account.',
            ),
            prefixIcon: const Icon(Icons.person_outline_rounded, size: 17),
          ),
          CockpitField(
            controller: _password,
            readOnly: _busy,
            obscureText: _obscurePassword,
            autocorrect: false,
            enableSuggestions: false,
            textInputAction: TextInputAction.done,
            onSubmitted: (_) => _signIn(),
            label: tr(context, 'Administrator password'),
            prefixIcon: const Icon(Icons.lock_outline_rounded, size: 17),
            suffixIcon: IconButton(
              tooltip: tr(
                context,
                _obscurePassword ? 'Show password' : 'Hide password',
              ),
              onPressed: () =>
                  setState(() => _obscurePassword = !_obscurePassword),
              icon: Icon(
                _obscurePassword
                    ? Icons.visibility_outlined
                    : Icons.visibility_off_outlined,
                size: 18,
              ),
            ),
            validator: (value) => requiredText(context, value),
          ),
          ButtonRow(
            children: [
              CockpitActionButton(
                label: tr(context, _busy ? 'Signing in…' : 'Sign in'),
                icon: Icons.login_rounded,
                onPressed: _busy ? null : _signIn,
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildSessionHeader(BuildContext context, CenterSession session) {
    final user = session.user;
    final showTenantSelector = session.multiTenant || _tenants.length > 1;
    final selectedId = _selectedTenantId;
    final activeTenant = session.activeTenant;

    return CockpitSectionCard(
      icon: Icons.admin_panel_settings_outlined,
      title: 'Center administration',
      subtitle: _activeClient?.origin.toString(),
      trailing: Wrap(
        spacing: 8,
        runSpacing: 8,
        children: [
          if (user != null)
            CockpitStatusPill(
              label:
                  '${user.username} · ${tr(context, user.isSuperAdmin ? 'Super Admin' : 'Tenant Admin')}',
              tone: user.isSuperAdmin ? PillTone.info : PillTone.neutral,
              icon: user.isSuperAdmin
                  ? Icons.shield_outlined
                  : Icons.person_outline_rounded,
            ),
          CockpitStatusPill(
            label: tr(
              context,
              session.multiTenant ? 'Multi-tenant' : 'Single-tenant',
            ),
            tone: session.multiTenant ? PillTone.ok : PillTone.neutral,
          ),
          if (session.storageDriver.isNotEmpty)
            CockpitStatusPill(
              label: session.storageDriver,
              tone: PillTone.neutral,
            ),
          CockpitStatusPill(
            label: _modeLabel(context, session.mode),
            tone: session.needsSetup ? PillTone.warn : PillTone.ok,
          ),
        ],
      ),
      children: [
        if (_busy) const LinearProgressIndicator(),
        if (_error case final error?) FailureText(error),
        if (showTenantSelector) ...[
          if (_tenants.isEmpty)
            Text(tr(context, 'No tenants available'))
          else
            CockpitSelectField<String>(
              fieldKey: const Key('center-tenant-selector'),
              label: tr(context, 'Active tenant'),
              value: selectedId,
              items: [
                for (final tenant in _tenants)
                  DropdownMenuItem<String>(
                    value: tenant.id,
                    child: Text(
                      _formatTenantOption(context, tenant),
                      overflow: TextOverflow.ellipsis,
                    ),
                  ),
              ],
              onChanged: _busy ? null : _switchTenant,
            ),
        ],
        if (activeTenant != null)
          CockpitInsetBox(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 6,
              children: [
                if (activeTenant.networkId.isNotEmpty)
                  CockpitMetaRow(
                    label: 'Network ID',
                    value: activeTenant.networkId,
                    monospace: true,
                    copyable: true,
                  ),
                CockpitMetaRow(
                  label: 'Node quota',
                  value: activeTenant.maxNodes > 0
                      ? '${activeTenant.nodeCount} / ${activeTenant.maxNodes}'
                      : '${activeTenant.nodeCount} (${tr(context, 'Unlimited')})',
                ),
                CockpitMetaRow(
                  label: 'Relay limit',
                  value: activeTenant.maxRelayMbps > 0
                      ? '${activeTenant.maxRelayMbps} Mbps'
                      : tr(context, 'Unlimited'),
                ),
              ],
            ),
          ),
        ButtonRow(
          children: [
            OutlinedButton.icon(
              onPressed: _busy ? null : _refresh,
              icon: const Icon(Icons.refresh_rounded, size: 16),
              label: Text(tr(context, 'Reload session')),
            ),
            if (session.isSuperAdmin && session.multiTenant)
              CockpitActionButton(
                label: tr(context, 'Create tenant'),
                icon: Icons.add_business_outlined,
                onPressed: _busy ? null : _openCreateTenantDialog,
              ),
            OutlinedButton.icon(
              onPressed: _busy ? null : _signOut,
              icon: const Icon(Icons.logout_rounded, size: 16),
              label: Text(tr(context, 'Sign out')),
            ),
          ],
        ),
      ],
    );
  }

  String _formatTenantOption(BuildContext context, CenterTenantSummary tenant) {
    final base = tenant.slug.isNotEmpty && tenant.slug != tenant.displayLabel
        ? '${tenant.displayLabel} (${tenant.slug})'
        : tenant.displayLabel;
    final counts = '${tenant.onlineCount}/${tenant.nodeCount}';
    final status = tenant.isSuspended
        ? ' · ${tr(context, 'Suspended')}'
        : '';
    return '$base · $counts$status';
  }

  Widget _buildWorkspaceCards(BuildContext context, CenterSession session) {
    final p = CockpitPalette.of(context);
    final totalNodes =
        (_overview?['nodeCount'] as num?)?.toInt() ?? _nodes.length;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: 12,
      children: [
        CockpitSectionCard(
          icon: Icons.devices_outlined,
          title: 'Nodes',
          trailing: CockpitStatusPill(
            label: '$totalNodes',
            tone: PillTone.neutral,
          ),
          children: [
            if (_nodes.isEmpty)
              Text(
                tr(context, 'No nodes in this tenant'),
                style: Theme.of(
                  context,
                ).textTheme.bodySmall?.copyWith(color: p.muted),
              )
            else
              for (final node in _nodes)
                CockpitInsetBox(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 12,
                    vertical: 8,
                  ),
                  child: Row(
                    spacing: 8,
                    children: [
                      Expanded(
                        child: Text(
                          '${node['hostname'] ?? node['name'] ?? node['nodeKey'] ?? ''}',
                          overflow: TextOverflow.ellipsis,
                        ),
                      ),
                      CockpitStatusPill(
                        label: '${node['status'] ?? ''}',
                        tone: node['online'] == true
                            ? PillTone.ok
                            : PillTone.neutral,
                        compact: true,
                      ),
                    ],
                  ),
                ),
          ],
        ),
        CockpitSectionCard(
          icon: Icons.vpn_key_outlined,
          title: 'Enrollment keys',
          trailing: CockpitStatusPill(
            label: '${_keys.length}',
            tone: PillTone.neutral,
          ),
          children: [
            if (_keys.isEmpty)
              Text(
                tr(context, 'No enrollment keys in this tenant'),
                style: Theme.of(
                  context,
                ).textTheme.bodySmall?.copyWith(color: p.muted),
              )
            else
              for (final key in _keys)
                CockpitInsetBox(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 12,
                    vertical: 8,
                  ),
                  child: Row(
                    spacing: 8,
                    children: [
                      Expanded(
                        child: Text(
                          '${key['label'] ?? key['id'] ?? ''}',
                          overflow: TextOverflow.ellipsis,
                        ),
                      ),
                      CockpitStatusPill(
                        label: '${key['state'] ?? ''}',
                        tone: key['state'] == 'active'
                            ? PillTone.ok
                            : PillTone.neutral,
                        compact: true,
                      ),
                    ],
                  ),
                ),
          ],
        ),
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    final session = _session;
    return AppPage(
      children: [
        if (session == null)
          _buildLogin(context)
        else ...[
          _buildSessionHeader(context, session),
          _buildWorkspaceCards(context, session),
        ],
      ],
    );
  }
}

class _CreateTenantDialog extends StatefulWidget {
  const _CreateTenantDialog({required this.client});

  final CenterClient client;

  @override
  State<_CreateTenantDialog> createState() => _CreateTenantDialogState();
}

class _CreateTenantDialogState extends State<_CreateTenantDialog> {
  final _form = GlobalKey<FormState>();
  final _slug = TextEditingController();
  final _name = TextEditingController();
  final _maxNodes = TextEditingController(text: '0');
  final _maxRelay = TextEditingController(text: '0');
  Object? _error;
  bool _busy = false;

  @override
  void dispose() {
    _slug.dispose();
    _name.dispose();
    _maxNodes.dispose();
    _maxRelay.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    if (_busy || !(_form.currentState?.validate() ?? false)) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final tenant = await widget.client.createTenant(
        slug: _slug.text.trim(),
        name: _name.text.trim(),
        maxNodes: int.tryParse(_maxNodes.text.trim()) ?? 0,
        maxRelayMbps: double.tryParse(_maxRelay.text.trim()) ?? 0,
      );
      if (mounted) Navigator.of(context).pop(tenant);
    } on Object catch (error) {
      if (mounted) setState(() => _error = error);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) => AlertDialog(
    title: const CockpitPanelHeader(
      icon: Icons.add_business_outlined,
      title: 'Create tenant',
      subtitle: 'Create a new isolated tenant workspace on this center.',
    ),
    scrollable: true,
    content: SizedBox(
      width: 440,
      child: Form(
        key: _form,
        canPop: !_busy,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          spacing: 12,
          children: [
            if (_busy) const LinearProgressIndicator(),
            if (_error case final error?) FailureText(error),
            CockpitField(
              controller: _slug,
              readOnly: _busy,
              monospace: true,
              label: tr(context, 'Tenant slug'),
              hint: tr(context, 'e.g. acme'),
              validator: (value) {
                final text = value?.trim() ?? '';
                if (!RegExp(r'^[a-z0-9][a-z0-9-]{0,62}$').hasMatch(text)) {
                  return tr(
                    context,
                    'Enter a valid tenant slug (lowercase letters, digits, hyphens).',
                  );
                }
                return null;
              },
            ),
            CockpitField(
              controller: _name,
              readOnly: _busy,
              label: tr(context, 'Tenant name'),
              hint: tr(context, 'e.g. Acme Corp'),
              validator: (value) => requiredText(context, value),
            ),
            CockpitField(
              controller: _maxNodes,
              readOnly: _busy,
              keyboardType: TextInputType.number,
              label: tr(context, 'Max nodes (0 = unlimited)'),
            ),
            CockpitField(
              controller: _maxRelay,
              readOnly: _busy,
              keyboardType: const TextInputType.numberWithOptions(
                decimal: true,
              ),
              label: tr(context, 'Max relay Mbps (0 = unlimited)'),
            ),
          ],
        ),
      ),
    ),
    actions: [
      TextButton(
        onPressed: _busy ? null : () => Navigator.of(context).pop(),
        child: Text(tr(context, 'Cancel')),
      ),
      CockpitActionButton(
        label: tr(context, 'Create'),
        icon: Icons.check_rounded,
        onPressed: _busy ? null : _submit,
      ),
    ],
  );
}
